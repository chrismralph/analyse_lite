# GTI Analysis Report
Generated on: 2026-07-31 12:58:03


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for [cirencester.ac.uk](https://www.virustotal.com/gui/domain/cirencester.ac.uk)

---

## I. Executive Summary

A threat intelligence assessment was conducted on the core domain infrastructure of **Cirencester College** ([cirencester.ac.uk](https://www.virustotal.com/gui/domain/cirencester.ac.uk)). The domain serves as a key web asset for educational services, student portals, and remote learning environments. 

Overall, the core web domain [cirencester.ac.uk](https://www.virustotal.com/gui/domain/cirencester.ac.uk) maintains an **UNDETECTED** verdict with a **NONE** risk severity score, passing 0/91 security vendor engine checks. Associated top-level web endpoints and subdomains present clean vendor evaluation rates, indicating that primary public-facing assets are currently clean of active direct hosting of malicious payloads or phishing redirects.

However, historical network telemetry indicates elevated risk due to **communicating malicious files**. Specifically, a high-severity binary payload—[3c64c063423a (3c64c063423a...)](https://www.virustotal.com/gui/file/3c64c063423afb1f67a70a5115275ce7084f4120e52c341835ca1f2de62a472a)—with a vendor detection rate of **41/75**, has been observed initiating network communications with the target domain infrastructure. This behavior indicates potential historical exploitation, unauthorized staging of files via vulnerable student/staff portals, or misuse of domain resources in Command and Control (C2) or exfiltration workflows.

Additionally, domain resolutions show IP infrastructure changes spanning across historical IPs ([80.82.116.207](https://www.virustotal.com/gui/ip-address/80.82.116.207), [195.194.86.33](https://www.virustotal.com/gui/ip-address/195.194.86.33), and [195.194.86.34](https://www.virustotal.com/gui/ip-address/195.194.86.34)). A broad attack surface exists across 15 identified subdomains providing student access, remote access gateway functions, and learning management system (LMS) portals.

---

## II. Threat Actors and Campaigns

Currently, no specific Advanced Persistent Threat (APT) groups or structured threat campaigns are explicitly attributed in the immediate telemetry for [cirencester.ac.uk](https://www.virustotal.com/gui/domain/cirencester.ac.uk) or the associated communicating payload [3c64c063423a (3c64c063423a...)](https://www.virustotal.com/gui/file/3c64c063423afb1f67a70a5115275ce7084f4120e52c341835ca1f2de62a472a).

### Campaign Context & Threat Landscape Analysis
Despite the lack of named attribution, the presence of [3c64c063423a (3c64c063423a...)](https://www.virustotal.com/gui/file/3c64c063423afb1f67a70a5115275ce7084f4120e52c341835ca1f2de62a472a) (flagged by 41 vendors) strongly suggests commodity malware or opportunistic cybercrime activity targeting academic environments. Educational institutions regularly face campaigns utilizing automated scanners and exploit frameworks aimed at:
1. **LMS & Remote Endpoint Exploitation**: Vulnerable web services such as Moodle ([moodle3.cirencester.ac.uk](https://www.virustotal.com/gui/domain/moodle3.cirencester.ac.uk)) or remote gateways ([gateway.cirencester.ac.uk](https://www.virustotal.com/gui/domain/gateway.cirencester.ac.uk)) are commonly targeted for web shell deployment and unauthorized upload of executable payloads.
2. **Domain Trust Abuse**: Threat actors utilize trusted `.ac.uk` domain spaces to host intermediate redirectors or bypass reputation-based web filtering for outbound malware traffic.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Network Telemetry Auditing**: Immediately query Network Security Monitoring (NSM), DNS logs, and firewall traffic for connections linking internal network hosts or external clients to payload [3c64c063423a (3c64c063423a...)](https://www.virustotal.com/gui/file/3c64c063423afb1f67a70a5115275ce7084f4120e52c341835ca1f2de62a472a) and associated IP infrastructure.
2. **Subdomain and Gateway Hardening**: Perform security reviews and access control audits on high-risk subdomains, particularly [staging.cirencester.ac.uk](https://www.virustotal.com/gui/domain/staging.cirencester.ac.uk), [gateway.cirencester.ac.uk](https://www.virustotal.com/gui/domain/gateway.cirencester.ac.uk), [secure.cirencester.ac.uk](https://www.virustotal.com/gui/domain/secure.cirencester.ac.uk), and [foldr.cirencester.ac.uk](https://www.virustotal.com/gui/domain/foldr.cirencester.ac.uk). Ensure web application firewalls (WAF) inspect file uploads on [https://moodle3.cirencester.ac.uk/](https://www.virustotal.com/gui/url/14efc5d0150a5ec2886ee87d82f569f5471875977e1fc9c0c59e274ec5bddca7).
3. **Ingest Threat Indicators**: Add identified malicious file signatures and historical server infrastructure to SIEM/EDR detection policies.

### Draft YARA Rule Syntax
The following YARA rule is designed to detect occurrences of malware payloads communicating with or referencing the institutional domain space:

```yara
rule ThreatIntel_Communicating_Malware_3c64c063
{
    meta:
        description = "Detects malicious executable payload 3c64c063423a communicating with target domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        sample_hash = "3c64c063423afb1f67a70a5115275ce7084f4120e52c341835ca1f2de62a472a"
        target_domain = "cirencester.ac.uk"

    strings:
        $mz = { 4D 5A }
        $domain = "cirencester.ac.uk" ascii wide nocase
        $hash_ref = "3c64c063423afb1f67a70a5115275ce7084f4120e52c341835ca1f2de62a472a" ascii wide

    condition:
        $mz at 0 and ($domain or $hash_ref)
}
```

### Network Blocklist Candidates
Security Operations Center (SOC) teams should monitor or implement network boundary restrictions for the following infrastructure components associated with historical resolutions and communications:

* **IP Addresses**:
  * [80.82.116.207](https://www.virustotal.com/gui/ip-address/80.82.116.207) *(Historical resolution: 2022-07-25)*
  * [195.194.86.33](https://www.virustotal.com/gui/ip-address/195.194.86.33) *(Historical resolution: 2019-08-19)*
  * [195.194.86.34](https://www.virustotal.com/gui/ip-address/195.194.86.34) *(Historical resolution: 2014-03-07)*

---

## IV. Key Threats Identified

### High Severity Threats

#### Malicious Communicating File
* **File Identifier**: [3c64c063423a (3c64c063423a...)](https://www.virustotal.com/gui/file/3c64c063423afb1f67a70a5115275ce7084f4120e52c341835ca1f2de62a472a)
* **Detection Verdict**: **41 / 75 Security Vendors**
* **Threat Categorization**: Malicious Executable / Communicating Payload
* **Analysis**: This file represents the primary active threat indicator in the aggregated dataset. It established active network communication channels with endpoints under [cirencester.ac.uk](https://www.virustotal.com/gui/domain/cirencester.ac.uk). Such communication paths typically indicate an infected client calling back to server resources, or a host executing a payload downloaded directly from compromised institutional storage folders.
* **Risk Impact**: High probability of host compromise, potential credential harvesting, or lateral movement within local networks if an enterprise host initiates contact with this sample.

---

## V. Undetected/Benign Observations

### Domain Infrastructure
The domain [cirencester.ac.uk](https://www.virustotal.com/gui/domain/cirencester.ac.uk) is benignly rated (0/91 vendors flagging it). All observed web endpoints demonstrate clean security postures across AV engines:

* Root/Web URLs:
  * [https://www.cirencester.ac.uk/](https://www.virustotal.com/gui/url/f00f677ed1c019bb17423b4e560e4413be2164aef3bfa2b670b5d2f23a81f4d3) *(0/92 malicious)*
  * [http://www.cirencester.ac.uk/](https://www.virustotal.com/gui/url/02f6ca813adb3ca2e182c81b2bb89818fcd6c894b2358f7df54e48858559be81) *(0/92 malicious)*
  * [http://cirencester.ac.uk/](https://www.virustotal.com/gui/url/4393939cab86c1f7646dc366f3af15704e2595c9daaefc67cd001152692831ea) *(0/93 malicious)*
  * [https://cirencester.ac.uk/](https://www.virustotal.com/gui/url/cf3b053befffed97b8cdf247a3f373ad925e08215d79b3d669dc20059afd0dc8) *(0/92 malicious)*

* Functional Portals & Sub-resources:
  * [https://cconline.cirencester.ac.uk/](https://www.virustotal.com/gui/url/84d43af1172d2106c4c90877ede93a87cfca3910bb56c6299b93c63326dc83ff) *(0/95 malicious)*
  * [https://stars.cirencester.ac.uk/](https://www.virustotal.com/gui/url/aad62d14f5932b2d94b838b4e5a29ded9c154eae6202130ed0c6b5e06235fcb9) *(0/95 malicious)*
  * [https://moodle3.cirencester.ac.uk/](https://www.virustotal.com/gui/url/14efc5d0150a5ec2886ee87d82f569f5471875977e1fc9c0c59e274ec5bddca7) *(0/94 malicious)*
  * [https://cco.cirencester.ac.uk/](https://www.virustotal.com/gui/url/ceba20ca0dcbb775f73159bd1603ed3b84a4bce59c1ed63dd53660ae0aa22080) *(0/97 malicious)*
  * [http://cirencester.ac.uk/sundial](https://www.virustotal.com/gui/url/9981a5234d860abb42dbe184dc804b3249d2c02ffbf5b5bf4cadee17e932f91e) *(0/98 malicious)*
  * [https://intake.cirencester.ac.uk/](https://www.virustotal.com/gui/url/88f51d78e2a794a8c6c82b59ef5d0b73ee578b9e84660f5285682a3ac3c855a0) *(0/98 malicious)*
  * [http://cirencester.ac.uk/my-account/](https://www.virustotal.com/gui/url/129d4219b8ce0d2b90dd7884abbe6d31f87502bdcaa59659e56cf380687d4399) *(0/79 malicious)*

### Subdomain Architecture Analysis
The identified subdomains map to legitimate operational, learning, and administrative functions:
* **Academic Services**: [moodle3.cirencester.ac.uk](https://www.virustotal.com/gui/domain/moodle3.cirencester.ac.uk), [bksb.cirencester.ac.uk](https://www.virustotal.com/gui/domain/bksb.cirencester.ac.uk), [remslive.cirencester.ac.uk](https://www.virustotal.com/gui/domain/remslive.cirencester.ac.uk)
* **Remote Access & File Staging**: [foldr.cirencester.ac.uk](https://www.virustotal.com/gui/domain/foldr.cirencester.ac.uk), [gateway.cirencester.ac.uk](https://www.virustotal.com/gui/domain/gateway.cirencester.ac.uk), [staging.cirencester.ac.uk](https://www.virustotal.com/gui/domain/staging.cirencester.ac.uk), [secure.cirencester.ac.uk](https://www.virustotal.com/gui/domain/secure.cirencester.ac.uk)
* **Administrative Infrastructure**: [sitehelpdesk.cirencester.ac.uk](https://www.virustotal.com/gui/domain/sitehelpdesk.cirencester.ac.uk), [mta-sts.cirencester.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.cirencester.ac.uk), [epc.cirencester.ac.uk](https://www.virustotal.com/gui/domain/epc.cirencester.ac.uk), [intake.cirencester.ac.uk](https://www.virustotal.com/gui/domain/intake.cirencester.ac.uk), [worldservice.cirencester.ac.uk](https://www.virustotal.com/gui/domain/worldservice.cirencester.ac.uk), [sip.cirencester.ac.uk](https://www.virustotal.com/gui/domain/sip.cirencester.ac.uk), [lyncdiscover.cirencester.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.cirencester.ac.uk), and [search.cirencester.ac.uk](https://www.virustotal.com/gui/domain/search.cirencester.ac.uk).

While these entries are currently unflagged, subdomains such as [staging.cirencester.ac.uk](https://www.virustotal.com/gui/domain/staging.cirencester.ac.uk) and [gateway.cirencester.ac.uk](https://www.virustotal.com/gui/domain/gateway.cirencester.ac.uk) should be monitored continuously due to their typical vulnerability to configuration drift and unauthorized access.

---

## Target (DOMAIN): [cirencester.ac.uk](https://www.virustotal.com/gui/domain/cirencester.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.cirencester.ac.uk/](https://www.virustotal.com/gui/url/f00f677ed1c019bb17423b4e560e4413be2164aef3bfa2b670b5d2f23a81f4d3) *(Verdict: 0/92 malicious)*
  - [http://www.cirencester.ac.uk/](https://www.virustotal.com/gui/url/02f6ca813adb3ca2e182c81b2bb89818fcd6c894b2358f7df54e48858559be81) *(Verdict: 0/92 malicious)*
  - [http://cirencester.ac.uk/](https://www.virustotal.com/gui/url/4393939cab86c1f7646dc366f3af15704e2595c9daaefc67cd001152692831ea) *(Verdict: 0/93 malicious)*
  - [https://cirencester.ac.uk/](https://www.virustotal.com/gui/url/cf3b053befffed97b8cdf247a3f373ad925e08215d79b3d669dc20059afd0dc8) *(Verdict: 0/92 malicious)*
  - [https://cconline.cirencester.ac.uk/](https://www.virustotal.com/gui/url/84d43af1172d2106c4c90877ede93a87cfca3910bb56c6299b93c63326dc83ff) *(Verdict: 0/95 malicious)*
  - [https://stars.cirencester.ac.uk/](https://www.virustotal.com/gui/url/aad62d14f5932b2d94b838b4e5a29ded9c154eae6202130ed0c6b5e06235fcb9) *(Verdict: 0/95 malicious)*
  - [https://moodle3.cirencester.ac.uk/](https://www.virustotal.com/gui/url/14efc5d0150a5ec2886ee87d82f569f5471875977e1fc9c0c59e274ec5bddca7) *(Verdict: 0/94 malicious)*
  - [https://cco.cirencester.ac.uk/](https://www.virustotal.com/gui/url/ceba20ca0dcbb775f73159bd1603ed3b84a4bce59c1ed63dd53660ae0aa22080) *(Verdict: 0/97 malicious)*
  - [http://cirencester.ac.uk/sundial](https://www.virustotal.com/gui/url/9981a5234d860abb42dbe184dc804b3249d2c02ffbf5b5bf4cadee17e932f91e) *(Verdict: 0/98 malicious)*
  - [https://intake.cirencester.ac.uk/](https://www.virustotal.com/gui/url/88f51d78e2a794a8c6c82b59ef5d0b73ee578b9e84660f5285682a3ac3c855a0) *(Verdict: 0/98 malicious)*
  - [http://cirencester.ac.uk/my-account/](https://www.virustotal.com/gui/url/129d4219b8ce0d2b90dd7884abbe6d31f87502bdcaa59659e56cf380687d4399) *(Verdict: 0/79 malicious)*
- **Communicating Malicious Files**:
  - [3c64c063423a (3c64c063423a...)](https://www.virustotal.com/gui/file/3c64c063423afb1f67a70a5115275ce7084f4120e52c341835ca1f2de62a472a) *(Verdict: 41/75 malicious)*
- **IP / Domain Resolutions**:
  - [80.82.116.207](https://www.virustotal.com/gui/ip-address/80.82.116.207) *(Date: 2022-07-25)*
  - [195.194.86.33](https://www.virustotal.com/gui/ip-address/195.194.86.33) *(Date: 2019-08-19)*
  - [195.194.86.34](https://www.virustotal.com/gui/ip-address/195.194.86.34) *(Date: 2014-03-07)*
- **Subdomains**:
  - [sitehelpdesk.cirencester.ac.uk](https://www.virustotal.com/gui/domain/sitehelpdesk.cirencester.ac.uk)
  - [remslive.cirencester.ac.uk](https://www.virustotal.com/gui/domain/remslive.cirencester.ac.uk)
  - [bksb.cirencester.ac.uk](https://www.virustotal.com/gui/domain/bksb.cirencester.ac.uk)
  - [mta-sts.cirencester.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.cirencester.ac.uk)
  - [cirencester.ac.uk](https://www.virustotal.com/gui/domain/cirencester.ac.uk)
  - [epc.cirencester.ac.uk](https://www.virustotal.com/gui/domain/epc.cirencester.ac.uk)
  - [foldr.cirencester.ac.uk](https://www.virustotal.com/gui/domain/foldr.cirencester.ac.uk)
  - [intake.cirencester.ac.uk](https://www.virustotal.com/gui/domain/intake.cirencester.ac.uk)
  - [staging.cirencester.ac.uk](https://www.virustotal.com/gui/domain/staging.cirencester.ac.uk)
  - [worldservice.cirencester.ac.uk](https://www.virustotal.com/gui/domain/worldservice.cirencester.ac.uk)
  - [sip.cirencester.ac.uk](https://www.virustotal.com/gui/domain/sip.cirencester.ac.uk)
  - [lyncdiscover.cirencester.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.cirencester.ac.uk)
  - [gateway.cirencester.ac.uk](https://www.virustotal.com/gui/domain/gateway.cirencester.ac.uk)
  - [secure.cirencester.ac.uk](https://www.virustotal.com/gui/domain/secure.cirencester.ac.uk)
  - [search.cirencester.ac.uk](https://www.virustotal.com/gui/domain/search.cirencester.ac.uk)
---