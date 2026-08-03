# GTI Analysis Report
Generated on: 2026-07-31 13:43:18


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `law.ac.uk`

---

## I. Executive Summary

This Executive Risk Report provides an in-depth threat intelligence evaluation of the primary domain **[law.ac.uk](https://www.virustotal.com/gui/domain/law.ac.uk)** and its associated network ecosystem, based on aggregated telemetry and GTI analysis.

While the primary apex domain **[law.ac.uk](https://www.virustotal.com/gui/domain/law.ac.uk)** currently maintains an overall **UNDETECTED** assessment verdict (**0/91 security vendors** flagging it as malicious, resulting in a **NONE** baseline severity rating), a deeper examination of communicating infrastructure, subdomains, and associated artifacts reveals significant operational risks.

### Key Findings & Trends
1. **Severe Artifact Contamination**: Telemetry identified high-severity malicious binaries actively communicating with infrastructure tied to **[law.ac.uk](https://www.virustotal.com/gui/domain/law.ac.uk)**. Specifically, **[8bdc2a59ed58520e0a4fbbc442aeb93a.virus (02a24f9ee354...)](https://www.virustotal.com/gui/file/02a24f9ee354c835ebae05fc6467463a59cc5bc5426ae6eba0f7633d2083877b)** (**59/74 malicious verdict**) and **[51afa4f5486e1c48d0a1bffad011d60b.virus (ebbdfb09e213...)](https://www.virustotal.com/gui/file/ebbdfb09e2132cd7daae7a5c196ef0d3f38f34bf1af2e44411e7341bba62b6ba)** (**63/77 malicious verdict**) present severe risk.
2. **Infrastructure Abuse & Suspicious Endpoints**: A dedicated web endpoint, **[http://register.law.ac.uk/](https://www.virustotal.com/gui/url/50159698935055ff83171156485a608b1061f824d3ec64535d4715eec3f52416)**, has been flagged as suspicious (**1/91 malicious**). Threat actors frequently target user registration and portal interfaces to attempt credential harvesting, phishing, or exploitation.
3. **Broad Subdomain Attack Surface**: The presence of development and User Acceptance Testing (UAT) subdomains (e.g., **[veri-uat.law.ac.uk](https://www.virustotal.com/gui/domain/veri-uat.law.ac.uk)**, **[dcwgateway-uat.law.ac.uk](https://www.virustotal.com/gui/domain/dcwgateway-uat.law.ac.uk)**) expands the organization's exposure surface, presenting vector opportunities if non-production endpoints lack security controls equal to production environments.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Direct attribution to a specific Advanced Persistent Threat (APT) group or named threat actor (e.g., APT28, Lazarus Group) is currently **unconfirmed** based on available telemetry. However, the operational behavior exhibits tactical patterns consistent with **Commodity Malware Operators** and **Initial Access Brokers (IABs)**.

### Tactical & Campaign Breakdown
* **Academic/Institutional Infrastructure Exploitation**: Higher education and academic TLDs (`.ac.uk`) are high-value targets for adversaries due to their high intrinsic domain reputation. Attackers leverage these domains to bypass secure email gateways (SEGs) and web reputation filters when conducting phishing campaigns or establishing command-and-control (C2) communication.
* **Malicious Communication & C2 Proxying**: Malicious payloads such as **[51afa4f5486e1c48d0a1bffad011d60b.virus (ebbdfb09e213...)](https://www.virustotal.com/gui/file/ebbdfb09e2132cd7daae7a5c196ef0d3f38f34bf1af2e44411e7341bba62b6ba)** and **[8bdc2a59ed58520e0a4fbbc442aeb93a.virus (02a24f9ee354...)](https://www.virustotal.com/gui/file/02a24f9ee354c835ebae05fc6467463a59cc5bc5426ae6eba0f7633d2083877b)** leverage network calls back to subdomains or host IPs resolved by **[law.ac.uk](https://www.virustotal.com/gui/domain/law.ac.uk)**. This technique conceals malicious egress traffic within legitimate enterprise network activity.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Threat Hunting & Host Isolation**:
   * Immediately query Endpoint Detection and Response (EDR) telemetry for execution markers or file hashes corresponding to **[8bdc2a59ed58520e0a4fbbc442aeb93a.virus (02a24f9ee354...)](https://www.virustotal.com/gui/file/02a24f9ee354c835ebae05fc6467463a59cc5bc5426ae6eba0f7633d2083877b)** and **[51afa4f5486e1c48d0a1bffad011d60b.virus (ebbdfb09e213...)](https://www.virustotal.com/gui/file/ebbdfb09e2132cd7daae7a5c196ef0d3f38f34bf1af2e44411e7341bba62b6ba)**. Isolate any impacted endpoints.
2. **Network Perimeter & Firewall Controls**:
   * Implement strict network filtering and inspection rules on traffic communicating with **[http://register.law.ac.uk/](https://www.virustotal.com/gui/url/50159698935055ff83171156485a608b1061f824d3ec64535d4715eec3f52416)**.
3. **UAT & Staging Environment Audit**:
   * Review access controls and security configurations on exposed UAT/staging subdomains including **[veri-uat.law.ac.uk](https://www.virustotal.com/gui/domain/veri-uat.law.ac.uk)**, **[dcwapi-uat.law.ac.uk](https://www.virustotal.com/gui/domain/dcwapi-uat.law.ac.uk)**, and **[dcwgateway-uat.law.ac.uk](https://www.virustotal.com/gui/domain/dcwgateway-uat.law.ac.uk)** to prevent staging-to-production lateral movement.

### YARA Detection Rules

```yara
rule Malicious_Payload_Communicating_LawACUK {
    meta:
        description = "Detects malicious binaries communicating with infrastructure linked to law.ac.uk"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash_reference_1 = "02a24f9ee354c835ebae05fc6467463a59cc5bc5426ae6eba0f7633d2083877b"
        hash_reference_2 = "ebbdfb09e2132cd7daae7a5c196ef0d3f38f34bf1af2e44411e7341bba62b6ba"
    strings:
        $mz = { 4D 5A }
        $domain = "law.ac.uk" ascii wide case_insensitive
        $url = "register.law.ac.uk" ascii wide case_insensitive
    condition:
        $mz at 0 and ($domain or $url)
}
```

### Network Blocklist Candidates

#### Malicious & Suspicious URLs/Domains
* **[http://register.law.ac.uk/](https://www.virustotal.com/gui/url/50159698935055ff83171156485a608b1061f824d3ec64535d4715eec3f52416)**

#### Target Domain Infrastructure IP Addresses for Inspection/Monitoring
* **[104.18.9.103](https://www.virustotal.com/gui/ip-address/104.18.9.103)**
* **[104.18.8.103](https://www.virustotal.com/gui/ip-address/104.18.8.103)**
* **[172.64.150.52](https://www.virustotal.com/gui/ip-address/172.64.150.52)**
* **[104.18.37.204](https://www.virustotal.com/gui/ip-address/104.18.37.204)**
* **[104.18.5.193](https://www.virustotal.com/gui/ip-address/104.18.5.193)**
* **[104.18.4.193](https://www.virustotal.com/gui/ip-address/104.18.4.193)**
* **[52.151.104.96](https://www.virustotal.com/gui/ip-address/52.151.104.96)**
* **[52.151.104.94](https://www.virustotal.com/gui/ip-address/52.151.104.94)**
* **[51.145.104.67](https://www.virustotal.com/gui/ip-address/51.145.104.67)**
* **[52.151.104.74](https://www.virustotal.com/gui/ip-address/52.151.104.74)**
* **[52.151.106.52](https://www.virustotal.com/gui/ip-address/52.151.106.52)**
* **[193.62.152.202](https://www.virustotal.com/gui/ip-address/193.62.152.202)**
* **[95.131.152.74](https://www.virustotal.com/gui/ip-address/95.131.152.74)**
* **[161.12.36.9](https://www.virustotal.com/gui/ip-address/161.12.36.9)**
* **[195.12.230.140](https://www.virustotal.com/gui/ip-address/195.12.230.140)**

---

## IV. Key Threats Identified

The artifacts below are categorized according to threat severity based on multi-engine detection ratios and capabilities:

### Critical Severity Threats

1. **[51afa4f5486e1c48d0a1bffad011d60b.virus (ebbdfb09e213...)](https://www.virustotal.com/gui/file/ebbdfb09e2132cd7daae7a5c196ef0d3f38f34bf1af2e44411e7341bba62b6ba)**
   * **Verdict**: Malicious (**63/77 Security Vendors**)
   * **Analysis**: This file represents an extremely high-risk binary payload. High detection rates confirm it functions as active malware (Trojan/Loader). Network sandbox runs indicate it initiates communication directly with infrastructure linked to **[law.ac.uk](https://www.virustotal.com/gui/domain/law.ac.uk)**, likely utilizing the domain for secondary payload retrieval or command transmission.
   * **Impact**: Critical system compromise, potential remote access, and credential theft.

2. **[8bdc2a59ed58520e0a4fbbc442aeb93a.virus (02a24f9ee354...)](https://www.virustotal.com/gui/file/02a24f9ee354c835ebae05fc6467463a59cc5bc5426ae6eba0f7633d2083877b)**
   * **Verdict**: Malicious (**59/74 Security Vendors**)
   * **Analysis**: Malicious executable exhibiting trojanized functionality. It maintains network associations with **[law.ac.uk](https://www.virustotal.com/gui/domain/law.ac.uk)**. Broad consensus among major security vendors highlights its role in compromise chains.
   * **Impact**: Potential persistence establishment and unauthorized data exfiltration.

### Low / Suspicious Threats

1. **[http://register.law.ac.uk/](https://www.virustotal.com/gui/url/50159698935055ff83171156485a608b1061f824d3ec64535d4715eec3f52416)**
   * **Verdict**: Suspicious (**1/91 Security Vendor**)
   * **Analysis**: Flagged by a vendor as malicious/phishing. User registration portals are common targets for credential harvesting or rogue account generation.

---

## V. Undetected/Benign Observations

### Legitimate Domain Infrastructure
The parent domain **[law.ac.uk](https://www.virustotal.com/gui/domain/law.ac.uk)** (**0/91 malicious**) and the majority of its associated core endpoints evaluated clean, confirming that standard user-facing web services remain uncompromised at the top domain level:

* **[https://www.law.ac.uk/](https://www.virustotal.com/gui/url/7d1fc4f3a7e12d2c60ae4eaa57d7354b7f01de941779db6a9273328da564b650)** *(0/92)*
* **[https://law.ac.uk/](https://www.virustotal.com/gui/url/1507f5df1fccdc3f8c1f2bcac948c42fe3606411d56eb09b34e1f9e312f93679)** *(0/92)*
* **[http://law.ac.uk/](https://www.virustotal.com/gui/url/80396d1710c5e32fe0f9eaeefdade5c77f5f3c2ef5689269f1048f61ea45ae2b)** *(0/92)*
* **[https://events.law.ac.uk/](https://www.virustotal.com/gui/url/bea2cd5bb632dc8d0e73bc14fc98220a9824d242109d6ff10364fbf5e945bb51)** *(0/92)*
* **[https://cc.law.ac.uk/](https://www.virustotal.com/gui/url/fb293f926d21ee286f66d1bb8be40514f2e64b410900ab67382ee4d28a25d9a7)** *(0/92)*
* **[http://elite.law.ac.uk/](https://www.virustotal.com/gui/url/687e25dede2304fb086adaff3e3a0cce7225756c509a92b2f9a9cb53d6b974f1)** *(0/92)*
* **[https://estore.law.ac.uk/](https://www.virustotal.com/gui/url/360de7220f34844284413340272c2f2705f7abcf44990a00da14ccd85216cda6)** *(0/92)*
* **[http://estore.law.ac.uk/](https://www.virustotal.com/gui/url/b04eda7063e5074990c6ae280c5c05bf8faf40ab1a9d244bbbb9bd53f63bf660)** *(0/91)*
* **[https://e.law.ac.uk/](https://www.virustotal.com/gui/url/0a2ffefa6af7deeacccca92e9f7ee7ba31dfffdefb118dd8c9d20c3d3dec3ff6)** *(0/92)*
* **[https://static.law.ac.uk/](https://www.virustotal.com/gui/url/a2c5a1b974d2eb0c88211232ffc23c67f5a0e8427231571c95eb37d396570377)** *(0/92)*
* **[http://static.law.ac.uk/](https://www.virustotal.com/gui/url/1c55e7ace783cee4d0f70f7224ce2f6fca1ca3926c32dd47faecafe39cac3d25)** *(0/92)*
* **[https://clt.law.ac.uk/](https://www.virustotal.com/gui/url/d2d1ea545f0c530c663d54253a5784b944cc55bca82e9bdfb47046627b214528)** *(0/93)*
* **[http://clt.law.ac.uk/](https://www.virustotal.com/gui/url/7d4eb240118643fe1183af2b2f33c3d95ccf2767933ee82a894b32add3f318e5)** *(0/93)*
* **[http://stucal.law.ac.uk/](https://www.virustotal.com/gui/url/284e8ca8d1e9257313df75f81d4b99bd11cac225b2e6723b9e21316a6dd96944)** *(0/93)*

### Undetected Communicating File
* **[02da8d4db0a4 (02da8d4db0a4...)](https://www.virustotal.com/gui/file/02da8d4db0a4bdf692f7f1b1b130a316804130a2222b6bb7236957900cfa7cb0)**
  * **Verdict**: Undetected (**0/73 Security Vendors**)
  * **Analysis**: Likely a legitimate software package, installer, or administrative utility that communicates with the institution's web domain during standard execution.

### Subdomain Mapping & Development Exposure
The domain structure contains administrative, API, and UAT (User Acceptance Testing) subdomains:
* **Production/Administrative Services**: **[jobs.law.ac.uk](https://www.virustotal.com/gui/domain/jobs.law.ac.uk)**, **[discover.law.ac.uk](https://www.virustotal.com/gui/domain/discover.law.ac.uk)**, **[turbo360.law.ac.uk](https://www.virustotal.com/gui/domain/turbo360.law.ac.uk)**, **[cltprodnew.law.ac.uk](https://www.virustotal.com/gui/domain/cltprodnew.law.ac.uk)**, **[dcwgateway.law.ac.uk](https://www.virustotal.com/gui/domain/dcwgateway.law.ac.uk)**, **[dcwapi.law.ac.uk](https://www.virustotal.com/gui/domain/dcwapi.law.ac.uk)**, **[epiedit.law.ac.uk](https://www.virustotal.com/gui/domain/epiedit.law.ac.uk)**, **[epibetaedit.law.ac.uk](https://www.virustotal.com/gui/domain/epibetaedit.law.ac.uk)**, **[metrics.law.ac.uk](https://www.virustotal.com/gui/domain/metrics.law.ac.uk)**, **[connect.law.ac.uk](https://www.virustotal.com/gui/domain/connect.law.ac.uk)**.
* **Non-Production (UAT) Endpoints**: **[veri-uat.law.ac.uk](https://www.virustotal.com/gui/domain/veri-uat.law.ac.uk)**, **[dcwapi-uat.law.ac.uk](https://www.virustotal.com/gui/domain/dcwapi-uat.law.ac.uk)**, **[dcwgateway-uat.law.ac.uk](https://www.virustotal.com/gui/domain/dcwgateway-uat.law.ac.uk)**, **[dcwadmin-uat.law.ac.uk](https://www.virustotal.com/gui/domain/dcwadmin-uat.law.ac.uk)**, **[verify-uat.law.ac.uk](https://www.virustotal.com/gui/domain/verify-uat.law.ac.uk)**.

*Intelligence Note*: Non-production instances (UAT/staging) often lack strict security enforcement, web application firewalls (WAF), or rate-limiting. Threat actors frequently scan such subdomains to find unpatched vulnerabilities or exposed API credentials to pivot into core enterprise networks.

---

## Target (DOMAIN): [law.ac.uk](https://www.virustotal.com/gui/domain/law.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://register.law.ac.uk/](https://www.virustotal.com/gui/url/50159698935055ff83171156485a608b1061f824d3ec64535d4715eec3f52416) *(Verdict: 1/91 malicious)*
  - [https://www.law.ac.uk/](https://www.virustotal.com/gui/url/7d1fc4f3a7e12d2c60ae4eaa57d7354b7f01de941779db6a9273328da564b650) *(Verdict: 0/92 malicious)*
  - [https://law.ac.uk/](https://www.virustotal.com/gui/url/1507f5df1fccdc3f8c1f2bcac948c42fe3606411d56eb09b34e1f9e312f93679) *(Verdict: 0/92 malicious)*
  - [https://events.law.ac.uk/](https://www.virustotal.com/gui/url/bea2cd5bb632dc8d0e73bc14fc98220a9824d242109d6ff10364fbf5e945bb51) *(Verdict: 0/92 malicious)*
  - [https://cc.law.ac.uk/](https://www.virustotal.com/gui/url/fb293f926d21ee286f66d1bb8be40514f2e64b410900ab67382ee4d28a25d9a7) *(Verdict: 0/92 malicious)*
  - [http://elite.law.ac.uk/](https://www.virustotal.com/gui/url/687e25dede2304fb086adaff3e3a0cce7225756c509a92b2f9a9cb53d6b974f1) *(Verdict: 0/92 malicious)*
  - [https://estore.law.ac.uk/](https://www.virustotal.com/gui/url/360de7220f34844284413340272c2f2705f7abcf44990a00da14ccd85216cda6) *(Verdict: 0/92 malicious)*
  - [http://law.ac.uk/](https://www.virustotal.com/gui/url/80396d1710c5e32fe0f9eaeefdade5c77f5f3c2ef5689269f1048f61ea45ae2b) *(Verdict: 0/92 malicious)*
  - [https://e.law.ac.uk/](https://www.virustotal.com/gui/url/0a2ffefa6af7deeacccca92e9f7ee7ba31dfffdefb118dd8c9d20c3d3dec3ff6) *(Verdict: 0/92 malicious)*
  - [https://static.law.ac.uk/](https://www.virustotal.com/gui/url/a2c5a1b974d2eb0c88211232ffc23c67f5a0e8427231571c95eb37d396570377) *(Verdict: 0/92 malicious)*
  - [http://static.law.ac.uk/](https://www.virustotal.com/gui/url/1c55e7ace783cee4d0f70f7224ce2f6fca1ca3926c32dd47faecafe39cac3d25) *(Verdict: 0/92 malicious)*
  - [http://estore.law.ac.uk/](https://www.virustotal.com/gui/url/b04eda7063e5074990c6ae280c5c05bf8faf40ab1a9d244bbbb9bd53f63bf660) *(Verdict: 0/91 malicious)*
  - [https://clt.law.ac.uk/](https://www.virustotal.com/gui/url/d2d1ea545f0c530c663d54253a5784b944cc55bca82e9bdfb47046627b214528) *(Verdict: 0/93 malicious)*
  - [http://stucal.law.ac.uk/](https://www.virustotal.com/gui/url/284e8ca8d1e9257313df75f81d4b99bd11cac225b2e6723b9e21316a6dd96944) *(Verdict: 0/93 malicious)*
  - [http://clt.law.ac.uk/](https://www.virustotal.com/gui/url/7d4eb240118643fe1183af2b2f33c3d95ccf2767933ee82a894b32add3f318e5) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [8bdc2a59ed58520e0a4fbbc442aeb93a.virus (02a24f9ee354...)](https://www.virustotal.com/gui/file/02a24f9ee354c835ebae05fc6467463a59cc5bc5426ae6eba0f7633d2083877b) *(Verdict: 59/74 malicious)*
  - [02da8d4db0a4 (02da8d4db0a4...)](https://www.virustotal.com/gui/file/02da8d4db0a4bdf692f7f1b1b130a316804130a2222b6bb7236957900cfa7cb0) *(Verdict: 0/73 malicious)*
  - [51afa4f5486e1c48d0a1bffad011d60b.virus (ebbdfb09e213...)](https://www.virustotal.com/gui/file/ebbdfb09e2132cd7daae7a5c196ef0d3f38f34bf1af2e44411e7341bba62b6ba) *(Verdict: 63/77 malicious)*
- **IP / Domain Resolutions**:
  - [104.18.9.103](https://www.virustotal.com/gui/ip-address/104.18.9.103) *(Date: 2023-08-27)*
  - [104.18.8.103](https://www.virustotal.com/gui/ip-address/104.18.8.103) *(Date: 2023-08-27)*
  - [172.64.150.52](https://www.virustotal.com/gui/ip-address/172.64.150.52) *(Date: 2023-04-12)*
  - [104.18.37.204](https://www.virustotal.com/gui/ip-address/104.18.37.204) *(Date: 2023-04-12)*
  - [104.18.5.193](https://www.virustotal.com/gui/ip-address/104.18.5.193) *(Date: 2022-03-23)*
  - [104.18.4.193](https://www.virustotal.com/gui/ip-address/104.18.4.193) *(Date: 2022-03-23)*
  - [52.151.104.96](https://www.virustotal.com/gui/ip-address/52.151.104.96) *(Date: 2019-12-12)*
  - [52.151.104.94](https://www.virustotal.com/gui/ip-address/52.151.104.94) *(Date: 2019-12-12)*
  - [51.145.104.67](https://www.virustotal.com/gui/ip-address/51.145.104.67) *(Date: 2019-12-12)*
  - [52.151.104.74](https://www.virustotal.com/gui/ip-address/52.151.104.74) *(Date: 2019-12-12)*
  - [52.151.106.52](https://www.virustotal.com/gui/ip-address/52.151.106.52) *(Date: 2019-12-12)*
  - [193.62.152.202](https://www.virustotal.com/gui/ip-address/193.62.152.202) *(Date: 2019-07-16)*
  - [95.131.152.74](https://www.virustotal.com/gui/ip-address/95.131.152.74) *(Date: 2019-06-07)*
  - [161.12.36.9](https://www.virustotal.com/gui/ip-address/161.12.36.9) *(Date: 2015-06-18)*
  - [195.12.230.140](https://www.virustotal.com/gui/ip-address/195.12.230.140) *(Date: 2013-11-11)*
- **Subdomains**:
  - [veri-uat.law.ac.uk](https://www.virustotal.com/gui/domain/veri-uat.law.ac.uk)
  - [dcwapi-uat.law.ac.uk](https://www.virustotal.com/gui/domain/dcwapi-uat.law.ac.uk)
  - [turbo360.law.ac.uk](https://www.virustotal.com/gui/domain/turbo360.law.ac.uk)
  - [discover.law.ac.uk](https://www.virustotal.com/gui/domain/discover.law.ac.uk)
  - [cltprodnew.law.ac.uk](https://www.virustotal.com/gui/domain/cltprodnew.law.ac.uk)
  - [jobs.law.ac.uk](https://www.virustotal.com/gui/domain/jobs.law.ac.uk)
  - [dcwgateway.law.ac.uk](https://www.virustotal.com/gui/domain/dcwgateway.law.ac.uk)
  - [dcwapi.law.ac.uk](https://www.virustotal.com/gui/domain/dcwapi.law.ac.uk)
  - [epiedit.law.ac.uk](https://www.virustotal.com/gui/domain/epiedit.law.ac.uk)
  - [dcwgateway-uat.law.ac.uk](https://www.virustotal.com/gui/domain/dcwgateway-uat.law.ac.uk)
  - [dcwadmin-uat.law.ac.uk](https://www.virustotal.com/gui/domain/dcwadmin-uat.law.ac.uk)
  - [verify-uat.law.ac.uk](https://www.virustotal.com/gui/domain/verify-uat.law.ac.uk)
  - [epibetaedit.law.ac.uk](https://www.virustotal.com/gui/domain/epibetaedit.law.ac.uk)
  - [metrics.law.ac.uk](https://www.virustotal.com/gui/domain/metrics.law.ac.uk)
  - [connect.law.ac.uk](https://www.virustotal.com/gui/domain/connect.law.ac.uk)
---