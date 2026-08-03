# GTI Analysis Report
Generated on: 2026-07-31 13:34:12


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain infrastructure associated with **[spr.ac.uk](https://www.virustotal.com/gui/domain/spr.ac.uk)** based on aggregated VirusTotal/GTI telemetry. The analysis evaluated the core target domain, associated subdomains, underlying IP resolutions, and communicating URLs.

The assessment concluded with an overall severity verdict of **NONE** (**UNDETECTED**). Out of 91 major security vendors, 0 flagged **[spr.ac.uk](https://www.virustotal.com/gui/domain/spr.ac.uk)** as malicious or suspicious. Network telemetry reveals historical transitions in hosting infrastructure, moving from legacy dedicated IP addresses (**[213.138.100.132](https://www.virustotal.com/gui/ip-address/213.138.100.132)**, **[5.153.225.114](https://www.virustotal.com/gui/ip-address/5.153.225.114)**, **[78.129.168.21](https://www.virustotal.com/gui/ip-address/78.129.168.21)**) to contemporary Cloudflare Content Delivery Network (CDN) edge nodes (**[104.21.42.51](https://www.virustotal.com/gui/ip-address/104.21.42.51)**, **[172.67.157.7](https://www.virustotal.com/gui/ip-address/172.67.157.7)**, and **[172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1)**).

All evaluated endpoints function as legitimate academic research portals, publication hosts, and open-data repositories. At present, there is no evidence of domain hijacking, malicious sub-domain abuse, active phishing campaigns, or malware delivery originating from this infrastructure.

---

## II. Threat Actors and Campaigns

Based on current GTI analysis and cross-correlation of provided indicators, **no Threat Actors or active Threat Campaigns** have been associated with **[spr.ac.uk](https://www.virustotal.com/gui/domain/spr.ac.uk)** or its infrastructure. 

* **Attribution**: None.
* **Campaign Tracking**: No campaign identifiers or operational footprints match the observed infrastructure.
* **Adversary Activity**: The domain exhibits patterns consistent with benign academic usage rather than adversary-controlled Command and Control (C2) or staging infrastructure.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Maintain Infrastructure Baselines**: Continue routine automated telemetry monitoring over **[spr.ac.uk](https://www.virustotal.com/gui/domain/spr.ac.uk)** and subdomains to detect potential DNS hijacking or unauthorized sub-domain creation.
2. **Avoid Network-Wide Blocking of Shared CDN IPs**: Do not block the active IP addresses **[172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1)**, **[172.67.157.7](https://www.virustotal.com/gui/ip-address/172.67.157.7)**, or **[104.21.42.51](https://www.virustotal.com/gui/ip-address/104.21.42.51)** at enterprise boundary firewalls, as these belong to shared Cloudflare infrastructure and blocking them could result in collateral denial of legitimate web traffic.
3. **Proactive Monitoring**: Deploy proactive hunting logic to identify potential domain typosquatting or phishing impersonations targeting academic domains.

### Proactive Detection Rules
Because no malicious file binaries were identified in the telemetry dataset, the following detection logic provides baseline string detection to monitor or hunt for prospective academic credential-harvesting artifacts or lures spoofing **[spr.ac.uk](https://www.virustotal.com/gui/domain/spr.ac.uk)**.

```yara
rule Hunt_Academic_Domain_Spoof_SPR {
    meta:
        description = "Proactive baseline detection for suspicious references to spr.ac.uk infrastructure in memory or artifacts"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain = "spr.ac.uk" ascii wide nocase
        $sub1 = "psi-encyclopedia.spr.ac.uk" ascii wide nocase
        $sub2 = "jspr.spr.ac.uk" ascii wide nocase
        $sub3 = "open-data.spr.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

### Network Blocklist Candidates
* **Malicious IPs**: None currently identified.
* **Malicious Domains**: None currently identified.

---

## IV. Key Threats Identified

A rigorous analysis of all submitted files and telemetry indicators was performed to identify potential threat vectors.

### Critical / High Severity
* *No critical or high-severity threat artifacts detected.*

### Medium / Low Severity
* *No medium or low-severity threat artifacts detected.*

---

## V. Undetected/Benign Observations

All infrastructure components analyzed within the dataset returned benign verdicts and show no evidence of malicious behavior across security vendor engines.

### Identified Benign Infrastructure & Subdomains

1. **Root Domain & Primary Portals**:
   * **[spr.ac.uk](https://www.virustotal.com/gui/domain/spr.ac.uk)** (Verdict: 0/91 malicious)
   * **[www.spr.ac.uk](https://www.virustotal.com/gui/domain/www.spr.ac.uk)**
   * Associated URL: **[https://spr.ac.uk/](https://www.virustotal.com/gui/url/60bc00b0834939e33ae7f06b7e3456d3dd6141a823bee46f4caef531142f0bbc)** (0/92)
   * Associated URL: **[http://spr.ac.uk/](https://www.virustotal.com/gui/url/80ddf9a38197db1766e627078337c386d654d5fbb71146e179a1efa9aec27121)** (0/92)
   * Associated URL: **[https://www.spr.ac.uk/](https://www.virustotal.com/gui/url/42022173050e6e5c7ec6fb7acbe768e9f0601b20a9957d0919c19d535aa8fb4a)** (0/94)

2. **Academic & Research Subdomains**:
   * **[psi-encyclopedia.spr.ac.uk](https://www.virustotal.com/gui/domain/psi-encyclopedia.spr.ac.uk)** and **[encyclopedia.spr.ac.uk](https://www.virustotal.com/gui/domain/encyclopedia.spr.ac.uk)**: Used for publishing reference encyclopedia material.
     * URL: **[https://psi-encyclopedia.spr.ac.uk/](https://www.virustotal.com/gui/url/5d03cc8b43fabcd8c36beb9036a716ab4d490ba306db154250068a0ece250ef7)** (0/92)
     * URL: **[http://psi-encyclopedia.spr.ac.uk/](https://www.virustotal.com/gui/url/30e1ab504cdf1e8f0fb780ad05040b6f5adf70f8a8c24cb6fb4d5bcc548cb037)** (0/92)
     * URL: **[http://spr.ac.uk/publications/psi-encyclopedia](https://www.virustotal.com/gui/url/3da6b1b9b13c82b88684f640a4a207f318684d36053b1c8d453f1206de645fed)** (0/98)
   * **[jspr.spr.ac.uk](https://www.virustotal.com/gui/domain/jspr.spr.ac.uk)**: Journal publication subdomain.
     * URL: **[https://jspr.spr.ac.uk/](https://www.virustotal.com/gui/url/d274f6fc058ab4a46a049fd31ca4b860df7d0e06642eecf5285614e6ea43bdc7)** (0/95)
   * **[open-data.spr.ac.uk](https://www.virustotal.com/gui/domain/open-data.spr.ac.uk)**: Open data repository endpoint.
     * URL: **[https://open-data.spr.ac.uk/](https://www.virustotal.com/gui/url/84b29dcc5599f93a08c4e3484c579636f317c3327d9fb810c3badb9716e706b3)** (0/97)

3. **IP Infrastructure Analysis**:
   * Active Cloudflare CDN Nodes: **[172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1)**, **[172.67.157.7](https://www.virustotal.com/gui/ip-address/172.67.157.7)**, and **[104.21.42.51](https://www.virustotal.com/gui/ip-address/104.21.42.51)** provide web optimization and DDoS mitigation services.
   * Historical IP Address Records: **[78.129.168.21](https://www.virustotal.com/gui/ip-address/78.129.168.21)** (2019), **[5.153.225.114](https://www.virustotal.com/gui/ip-address/5.153.225.114)** (2019), and **[213.138.100.132](https://www.virustotal.com/gui/ip-address/213.138.100.132)** (2015) reflect standard server migration over time without historical security alerts linked to this specific domain context.

---

## Target (DOMAIN): [spr.ac.uk](https://www.virustotal.com/gui/domain/spr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://spr.ac.uk/](https://www.virustotal.com/gui/url/60bc00b0834939e33ae7f06b7e3456d3dd6141a823bee46f4caef531142f0bbc) *(Verdict: 0/92 malicious)*
  - [http://psi-encyclopedia.spr.ac.uk/](https://www.virustotal.com/gui/url/30e1ab504cdf1e8f0fb780ad05040b6f5adf70f8a8c24cb6fb4d5bcc548cb037) *(Verdict: 0/92 malicious)*
  - [http://spr.ac.uk/](https://www.virustotal.com/gui/url/80ddf9a38197db1766e627078337c386d654d5fbb71146e179a1efa9aec27121) *(Verdict: 0/92 malicious)*
  - [https://psi-encyclopedia.spr.ac.uk/](https://www.virustotal.com/gui/url/5d03cc8b43fabcd8c36beb9036a716ab4d490ba306db154250068a0ece250ef7) *(Verdict: 0/92 malicious)*
  - [https://jspr.spr.ac.uk/](https://www.virustotal.com/gui/url/d274f6fc058ab4a46a049fd31ca4b860df7d0e06642eecf5285614e6ea43bdc7) *(Verdict: 0/95 malicious)*
  - [https://www.spr.ac.uk/](https://www.virustotal.com/gui/url/42022173050e6e5c7ec6fb7acbe768e9f0601b20a9957d0919c19d535aa8fb4a) *(Verdict: 0/94 malicious)*
  - [http://spr.ac.uk/publications/psi-encyclopedia](https://www.virustotal.com/gui/url/3da6b1b9b13c82b88684f640a4a207f318684d36053b1c8d453f1206de645fed) *(Verdict: 0/98 malicious)*
  - [https://open-data.spr.ac.uk/](https://www.virustotal.com/gui/url/84b29dcc5599f93a08c4e3484c579636f317c3327d9fb810c3badb9716e706b3) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1) *(Date: 2023-10-27)*
  - [172.67.157.7](https://www.virustotal.com/gui/ip-address/172.67.157.7) *(Date: 2023-09-06)*
  - [104.21.42.51](https://www.virustotal.com/gui/ip-address/104.21.42.51) *(Date: 2023-09-06)*
  - [78.129.168.21](https://www.virustotal.com/gui/ip-address/78.129.168.21) *(Date: 2019-11-04)*
  - [5.153.225.114](https://www.virustotal.com/gui/ip-address/5.153.225.114) *(Date: 2019-08-02)*
  - [213.138.100.132](https://www.virustotal.com/gui/ip-address/213.138.100.132) *(Date: 2015-04-21)*
- **Subdomains**:
  - [jspr.spr.ac.uk](https://www.virustotal.com/gui/domain/jspr.spr.ac.uk)
  - [encyclopedia.spr.ac.uk](https://www.virustotal.com/gui/domain/encyclopedia.spr.ac.uk)
  - [open-data.spr.ac.uk](https://www.virustotal.com/gui/domain/open-data.spr.ac.uk)
  - [spr.ac.uk](https://www.virustotal.com/gui/domain/spr.ac.uk)
  - [psi-encyclopedia.spr.ac.uk](https://www.virustotal.com/gui/domain/psi-encyclopedia.spr.ac.uk)
  - [www.spr.ac.uk](https://www.virustotal.com/gui/domain/www.spr.ac.uk)
---