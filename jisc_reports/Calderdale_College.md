# GTI Analysis Report
Generated on: 2026-07-31 12:56:06


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure Assessment & Associated Threat Telemetry

**Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Focus Targets:** [calderdale.ac.uk](https://www.virustotal.com/gui/domain/calderdale.ac.uk), [calderdaletraining.ac.uk](https://www.virustotal.com/gui/domain/calderdaletraining.ac.uk), and [mycalderdale.ac.uk](https://www.virustotal.com/gui/domain/mycalderdale.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the core digital infrastructure associated with Calderdale College, specifically examining [calderdale.ac.uk](https://www.virustotal.com/gui/domain/calderdale.ac.uk), [calderdaletraining.ac.uk](https://www.virustotal.com/gui/domain/calderdaletraining.ac.uk), and [mycalderdale.ac.uk](https://www.virustotal.com/gui/domain/mycalderdale.ac.uk). Direct security vendor scanning indicates that all three primary domains currently hold a **0/91 (UNDETECTED)** clean score with an overall severity verdict of **NONE**.

However, underlying network graph relationships and file communication telemetry reveal critical secondary risks. Specifically, threat telemetry links [calderdale.ac.uk](https://www.virustotal.com/gui/domain/calderdale.ac.uk) to active malware communication artifacts. A dropped payload, designated as [drop/1f9cccf9128811419814474290b (daa167ff031c...)](https://www.virustotal.com/gui/file/daa167ff031c6be8de41d9bdfff02a6ee4eea89802c0f81b1e31c2a9446cbbf6), exhibits a high-severity detection rate of **56/71 vendors**, actively attempting communication with target domain infrastructure. Furthermore, a secondary structured data file [response.json (19a1b026cfa8...)](https://www.virustotal.com/gui/file/19a1b026cfa8e59a79edd4b03478e7cc6ca02b425f7bd19ca4c08343ce438132) has been flagged by **1/76 vendor** as a potential telemetry or response payload linked to host interactions.

The primary risk vector does not stem from a direct malicious reputation on the web domains themselves, but rather from **abuse of legitimate institutional infrastructure**—either as a staging/hosting location for malicious drops or as a target of compromised endpoints reaching back to academic web applications.

---

## II. Threat Actors and Campaigns

### Attribution & Campaign Analysis
No named Advanced Persistent Threat (APT) group or specific cybercrime syndicate (e.g., FIN-groups, Ransomware-as-a-Service affiliates) is directly designated within the current VirusTotal / GTI intelligence dataset for these specific file hashes. 

However, behavioral analysis of the communicating artifacts provides significant context regarding the operational Tactics, Techniques, and Procedures (TTPs) involved:

* **Infrastructure Hijacking / Watering Hole Staging:** The presence of a high-detection binary payload like [drop/1f9cccf9128811419814474290b (daa167ff031c...)](https://www.virustotal.com/gui/file/daa167ff031c6be8de41d9bdfff02a6ee4eea89802c0f81b1e31c2a9446cbbf6) communicating directly with [calderdale.ac.uk](https://www.virustotal.com/gui/domain/calderdale.ac.uk) endpoints indicates that threat actors may be utilizing web application vulnerabilities (e.g., exposed endpoints on student/learner portals such as [ebsontracklearner.calderdale.ac.uk](https://www.virustotal.com/gui/domain/ebsontracklearner.calderdale.ac.uk)) for payload delivery, Command and Control (C2) callback routing, or data staging.
* **Secondary Staging via JSON Response Parsing:** The file [response.json (19a1b026cfa8...)](https://www.virustotal.com/gui/file/19a1b026cfa8e59a79edd4b03478e7cc6ca02b425f7bd19ca4c08343ce438132) represents an HTTP/API structured payload. Adversaries routinely leverage JSON payloads to transmit system profiling info, command-and-control configurations, or authentication tokens back and forth between dropped loaders and web applications.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint & Host Isolation:** Deploy IOC sweeps across enterprise endpoints to locate and isolate any instances matching the SHA-256 hash of [drop/1f9cccf9128811419814474290b (daa167ff031c...)](https://www.virustotal.com/gui/file/daa167ff031c6be8de41d9bdfff02a6ee4eea89802c0f81b1e31c2a9446cbbf6).
2. **Web Server & Application Security Audit:** Perform a security review of web services linked to [calderdale.ac.uk](https://www.virustotal.com/gui/domain/calderdale.ac.uk), specifically public-facing subdomains like [ebsontracklearner.calderdale.ac.uk](https://www.virustotal.com/gui/domain/ebsontracklearner.calderdale.ac.uk) and [digihub.calderdale.ac.uk](https://www.virustotal.com/gui/domain/digihub.calderdale.ac.uk), inspecting access logs for unusual HTTP POST request bodies or response outputs matching [response.json (19a1b026cfa8...)](https://www.virustotal.com/gui/file/19a1b026cfa8e59a79edd4b03478e7cc6ca02b425f7bd19ca4c08343ce438132).
3. **Historical IP & DNS Inspection:** Monitor egress traffic to resolution targets, specifically hosting nodes that overlap domains, such as [139.162.210.6](https://www.virustotal.com/gui/ip-address/139.162.210.6) (which resolves both [calderdale.ac.uk](https://www.virustotal.com/gui/domain/calderdale.ac.uk) and [calderdaletraining.ac.uk](https://www.virustotal.com/gui/domain/calderdaletraining.ac.uk)).

### YARA Detection Rules

```yara
rule Threat_Dropped_Payload_Communicating_Artifact {
    meta:
        description = "Detects dropped malicious executable payload communicating with institutional domain infrastructure"
        author = "Senior CTI Analyst"
        reference = "https://www.virustotal.com/gui/file/daa167ff031c6be8de41d9bdfff02a6ee4eea89802c0f81b1e31c2a9446cbbf6"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash = "daa167ff031c6be8de41d9bdfff02a6ee4eea89802c0f81b1e31c2a9446cbbf6"
    strings:
        $mz = { 4D 5A }
        $s1 = "calderdale.ac.uk" ascii wide case_insensitive
        $s2 = "drop/1f9cccf9128811419814474290b" ascii wide
    condition:
        $mz at 0 and any of ($s*)
}

rule Threat_Suspicious_JSON_Response_Payload {
    meta:
        description = "Detects structured JSON response file associated with suspicious C2 telemetry"
        author = "Senior CTI Analyst"
        reference = "https://www.virustotal.com/gui/file/19a1b026cfa8e59a79edd4b03478e7cc6ca02b425f7bd19ca4c08343ce438132"
        date = "2026-07-31"
        severity = "MEDIUM"
        hash = "19a1b026cfa8e59a79edd4b03478e7cc6ca02b425f7bd19ca4c08343ce438132"
    strings:
        $json_start = "{" ascii
        $json_end = "}" ascii
        $param1 = "response" ascii wide
        $param2 = "calderdale" ascii wide case_insensitive
    condition:
        $json_start at 0 and $json_end and all of ($param*) and filesize < 500KB
}
```

### Network Blocklist Candidates
* **Malicious Executable Files:**
  * [drop/1f9cccf9128811419814474290b (daa167ff031c...)](https://www.virustotal.com/gui/file/daa167ff031c6be8de41d9bdfff02a6ee4eea89802c0f81b1e31c2a9446cbbf6)
* **Suspicious Telemetry Files:**
  * [response.json (19a1b026cfa8...)](https://www.virustotal.com/gui/file/19a1b026cfa8e59a79edd4b03478e7cc6ca02b425f7bd19ca4c08343ce438132)
* **Infrastructure Monitoring Targets (IPs):**
  * [139.162.210.6](https://www.virustotal.com/gui/ip-address/139.162.210.6) (Linode infrastructure shared across training and main domains)
  * [212.71.249.11](https://www.virustotal.com/gui/ip-address/212.71.249.11)
  * [35.197.248.173](https://www.virustotal.com/gui/ip-address/35.197.248.173)

---

## IV. Key Threats Identified

### High / Critical Severity
* **Payload Artifact:** [drop/1f9cccf9128811419814474290b (daa167ff031c...)](https://www.virustotal.com/gui/file/daa167ff031c6be8de41d9bdfff02a6ee4eea89802c0f81b1e31c2a9446cbbf6)
  * **Detection Ratio:** 56/71 Vendors (Malicious)
  * **Threat Breakdown:** This file is a heavily flagged malicious dropped payload. Its direct association with [calderdale.ac.uk](https://www.virustotal.com/gui/domain/calderdale.ac.uk) indicates that host systems running this executable attempt network sessions back to the academic domain or drop this file during execution chains initiated via domain resources.

### Medium / Low Severity
* **Data Payload Artifact:** [response.json (19a1b026cfa8...)](https://www.virustotal.com/gui/file/19a1b026cfa8e59a79edd4b03478e7cc6ca02b425f7bd19ca4c08343ce438132)
  * **Detection Ratio:** 1/76 Vendors (Malicious)
  * **Threat Breakdown:** While predominantly benign in format (JSON), single-vendor vendor flagging combined with direct communication records to [calderdale.ac.uk](https://www.virustotal.com/gui/domain/calderdale.ac.uk) warrants categorization as a suspicious metadata asset, likely containing serialized data from C2 exchanges or malicious API queries.

---

## V. Undetected / Benign Observations

### Evaluation of Target Domains & Web URLs
All main target domains and queried web URLs yielded **0-count security vendor detections** across the board:

* **Domains Evaluation:**
  * [calderdale.ac.uk](https://www.virustotal.com/gui/domain/calderdale.ac.uk) (0/91) — **UNDETECTED**
  * [calderdaletraining.ac.uk](https://www.virustotal.com/gui/domain/calderdaletraining.ac.uk) (0/91) — **UNDETECTED**
  * [mycalderdale.ac.uk](https://www.virustotal.com/gui/domain/mycalderdale.ac.uk) (0/91) — **UNDETECTED**

* **Associated Endpoint URLs Evaluation:**
  * [https://calderdale.ac.uk/](https://www.virustotal.com/gui/url/89b9631e41c74a91972c76aeeb70b34709d6f19b4c9295d5d58f04fbb7401b47) (0/92)
  * [http://www.calderdale.ac.uk/](https://www.virustotal.com/gui/url/bc366d588ca33a7e125c0dac86184022672e209578eab0ddeb4c447dd107fcc7) (0/92)
  * [https://ebsontracklearner.calderdale.ac.uk/](https://www.virustotal.com/gui/url/48cb522dd2e90b88a84acbfc33ab21e4fb7926cc7bccf6f959ed829c393732af) (0/92)
  * [http://apprenticeships.calderdale.ac.uk/](https://www.virustotal.com/gui/url/379414537b3d2d245240929ea4e14ba0a91d73e6bb0522ba920d42997ccfe3fb) (0/92)
  * [https://apprenticeships.calderdale.ac.uk/](https://www.virustotal.com/gui/url/73c6ddb311e9fc2f01acc22988734236911f77b859a81b8d5d57eff2041acec0) (0/93)
  * [https://www.calderdale.ac.uk/](https://www.virustotal.com/gui/url/f72e9da762c2a3ec27a9b0158d67dac7642d29574ae4375e845508fa79623e3a) (0/92)
  * [https://digihub.calderdale.ac.uk/](https://www.virustotal.com/gui/url/aee186a04674be16c47495521eef125015c05657a8a1b9d4fed8d1a730985e2b) (0/91)
  * [http://calderdale.ac.uk/](https://www.virustotal.com/gui/url/ec554ce62c1bc5b085bb731dc34c8b7b7f38bec943a2f46e4eabacaabc4604ba) (0/91)

### Infrastructure & IP Resolution Telemetry
The subdomains and IP mapping demonstrate standard organizational hosting topologies:
* **Cloudflare Anycast Routing (2024 Resolution):** IPs [162.159.130.73](https://www.virustotal.com/gui/ip-address/162.159.130.73) and [162.159.129.73](https://www.virustotal.com/gui/ip-address/162.159.129.73) serve web frontends with DDoS mitigation.
* **Cloud Infrastructure (2018–2023):** IPs [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21), [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20), [35.197.248.173](https://www.virustotal.com/gui/ip-address/35.197.248.173), [130.211.66.99](https://www.virustotal.com/gui/ip-address/130.211.66.99), [139.162.210.6](https://www.virustotal.com/gui/ip-address/139.162.210.6), and [212.71.249.11](https://www.virustotal.com/gui/ip-address/212.71.249.11).
* **UK Academic Network JANET Routing (2015):** IP [195.195.32.100](https://www.virustotal.com/gui/ip-address/195.195.32.100).

### Active Subdomain Assets
Analysis of discovered subdomains indicates functional enterprise and educational IT endpoints. None of these subdomains currently exhibit malicious verdicts, though internal assets (such as SQL test databases or domain controllers) require monitoring:
* Internal / Infrastructure subdomains: [localhost.calderdale.ac.uk](https://www.virustotal.com/gui/domain/localhost.calderdale.ac.uk), [cc-da01.calderdale.ac.uk](https://www.virustotal.com/gui/domain/cc-da01.calderdale.ac.uk), [sslserverprotection.calderdale.ac.uk](https://www.virustotal.com/gui/domain/sslserverprotection.calderdale.ac.uk).
* Database & Prospect Testing: [ebsontrackprospect-sqltest.calderdale.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-sqltest.calderdale.ac.uk), [ebsontracklearner.calderdale.ac.uk](https://www.virustotal.com/gui/domain/ebsontracklearner.calderdale.ac.uk).
* Communications & Identity Services: [lyncdiscover.calderdale.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.calderdale.ac.uk), [sip.calderdale.ac.uk](https://www.virustotal.com/gui/domain/sip.calderdale.ac.uk), [enterpriseenrollment.calderdale.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.calderdale.ac.uk).
* General Portals & Services: [gtncr.calderdale.ac.uk](https://www.virustotal.com/gui/domain/gtncr.calderdale.ac.uk), [alterion.calderdale.ac.uk](https://www.virustotal.com/gui/domain/alterion.calderdale.ac.uk), [myday.calderdale.ac.uk](https://www.virustotal.com/gui/domain/myday.calderdale.ac.uk), [advent.calderdale.ac.uk](https://www.virustotal.com/gui/domain/advent.calderdale.ac.uk), [adora.calderdale.ac.uk](https://www.virustotal.com/gui/domain/adora.calderdale.ac.uk), [www2.calderdale.ac.uk](https://www.virustotal.com/gui/domain/www2.calderdale.ac.uk), [www.calderdaletraining.ac.uk](https://www.virustotal.com/gui/domain/www.calderdaletraining.ac.uk), and core apex [calderdale.ac.uk](https://www.virustotal.com/gui/domain/calderdale.ac.uk).

---

## Target (DOMAIN): [calderdale.ac.uk](https://www.virustotal.com/gui/domain/calderdale.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://calderdale.ac.uk/](https://www.virustotal.com/gui/url/89b9631e41c74a91972c76aeeb70b34709d6f19b4c9295d5d58f04fbb7401b47) *(Verdict: 0/92 malicious)*
  - [http://www.calderdale.ac.uk/](https://www.virustotal.com/gui/url/bc366d588ca33a7e125c0dac86184022672e209578eab0ddeb4c447dd107fcc7) *(Verdict: 0/92 malicious)*
  - [https://ebsontracklearner.calderdale.ac.uk/](https://www.virustotal.com/gui/url/48cb522dd2e90b88a84acbfc33ab21e4fb7926cc7bccf6f959ed829c393732af) *(Verdict: 0/92 malicious)*
  - [http://apprenticeships.calderdale.ac.uk/](https://www.virustotal.com/gui/url/379414537b3d2d245240929ea4e14ba0a91d73e6bb0522ba920d42997ccfe3fb) *(Verdict: 0/92 malicious)*
  - [https://apprenticeships.calderdale.ac.uk/](https://www.virustotal.com/gui/url/73c6ddb311e9fc2f01acc22988734236911f77b859a81b8d5d57eff2041acec0) *(Verdict: 0/93 malicious)*
  - [https://www.calderdale.ac.uk/](https://www.virustotal.com/gui/url/f72e9da762c2a3ec27a9b0158d67dac7642d29574ae4375e845508fa79623e3a) *(Verdict: 0/92 malicious)*
  - [https://digihub.calderdale.ac.uk/](https://www.virustotal.com/gui/url/aee186a04674be16c47495521eef125015c05657a8a1b9d4fed8d1a730985e2b) *(Verdict: 0/91 malicious)*
  - [http://calderdale.ac.uk/](https://www.virustotal.com/gui/url/ec554ce62c1bc5b085bb731dc34c8b7b7f38bec943a2f46e4eabacaabc4604ba) *(Verdict: 0/91 malicious)*
- **Communicating Malicious Files**:
  - [response.json (19a1b026cfa8...)](https://www.virustotal.com/gui/file/19a1b026cfa8e59a79edd4b03478e7cc6ca02b425f7bd19ca4c08343ce438132) *(Verdict: 1/76 malicious)*
  - [drop/1f9cccf9128811419814474290b (daa167ff031c...)](https://www.virustotal.com/gui/file/daa167ff031c6be8de41d9bdfff02a6ee4eea89802c0f81b1e31c2a9446cbbf6) *(Verdict: 56/71 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.130.73](https://www.virustotal.com/gui/ip-address/162.159.130.73) *(Date: 2024-09-12)*
  - [162.159.129.73](https://www.virustotal.com/gui/ip-address/162.159.129.73) *(Date: 2024-09-12)*
  - [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) *(Date: 2023-10-13)*
  - [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) *(Date: 2023-10-13)*
  - [35.197.248.173](https://www.virustotal.com/gui/ip-address/35.197.248.173) *(Date: 2019-12-04)*
  - [130.211.66.99](https://www.virustotal.com/gui/ip-address/130.211.66.99) *(Date: 2018-10-12)*
  - [139.162.210.6](https://www.virustotal.com/gui/ip-address/139.162.210.6) *(Date: 2018-05-03)*
  - [212.71.249.11](https://www.virustotal.com/gui/ip-address/212.71.249.11) *(Date: 2016-02-05)*
  - [195.195.32.100](https://www.virustotal.com/gui/ip-address/195.195.32.100) *(Date: 2015-06-30)*
- **Subdomains**:
  - [ebsontrackprospect-sqltest.calderdale.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-sqltest.calderdale.ac.uk)
  - [gtncr.calderdale.ac.uk](https://www.virustotal.com/gui/domain/gtncr.calderdale.ac.uk)
  - [sslserverprotection.calderdale.ac.uk](https://www.virustotal.com/gui/domain/sslserverprotection.calderdale.ac.uk)
  - [alterion.calderdale.ac.uk](https://www.virustotal.com/gui/domain/alterion.calderdale.ac.uk)
  - [myday.calderdale.ac.uk](https://www.virustotal.com/gui/domain/myday.calderdale.ac.uk)
  - [calderdale.ac.uk](https://www.virustotal.com/gui/domain/calderdale.ac.uk)
  - [advent.calderdale.ac.uk](https://www.virustotal.com/gui/domain/advent.calderdale.ac.uk)
  - [ebsontracklearner.calderdale.ac.uk](https://www.virustotal.com/gui/domain/ebsontracklearner.calderdale.ac.uk)
  - [adora.calderdale.ac.uk](https://www.virustotal.com/gui/domain/adora.calderdale.ac.uk)
  - [lyncdiscover.calderdale.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.calderdale.ac.uk)
  - [localhost.calderdale.ac.uk](https://www.virustotal.com/gui/domain/localhost.calderdale.ac.uk)
  - [cc-da01.calderdale.ac.uk](https://www.virustotal.com/gui/domain/cc-da01.calderdale.ac.uk)
  - [www2.calderdale.ac.uk](https://www.virustotal.com/gui/domain/www2.calderdale.ac.uk)
  - [sip.calderdale.ac.uk](https://www.virustotal.com/gui/domain/sip.calderdale.ac.uk)
  - [enterpriseenrollment.calderdale.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.calderdale.ac.uk)
---
## Target (DOMAIN): [calderdaletraining.ac.uk](https://www.virustotal.com/gui/domain/calderdaletraining.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [139.162.210.6](https://www.virustotal.com/gui/ip-address/139.162.210.6) *(Date: 2018-05-09)*
- **Subdomains**:
  - [www.calderdaletraining.ac.uk](https://www.virustotal.com/gui/domain/www.calderdaletraining.ac.uk)
---
## Target (DOMAIN): [mycalderdale.ac.uk](https://www.virustotal.com/gui/domain/mycalderdale.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---