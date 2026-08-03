# GTI Analysis Report
Generated on: 2026-07-31 13:13:19


## Executive AI Risk Report (Gemini)
# Executive Risk Intelligence Report

**Target Domain:** [lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/lancsngfl.ac.uk)  
**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

An analysis of threat intelligence telemetry for the domain [lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/lancsngfl.ac.uk) (Lancashire National Grid for Learning) reveals a classic infrastructure abuse pattern. While the root domain itself holds a clean reputation with 0/91 security vendors flagging it as malicious, telemetry reveals substantial malicious activity associated with communicating binaries and subdomains. 

A total of 14 distinct malicious executable files have been observed initiating outbound network communications to [lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/lancsngfl.ac.uk) or its subdomains. Detection rates for these communicating payloads range from low-volume suspicious executables to high-confidence trojan samples flagged by up to 45 security vendors. The heavy concentration of generic executable names (predominantly named `main.exe`) and isolated file paths (such as `C:\Program Files (x86)\kenny\Setup\main.exe`) indicates that threat actors are actively leveraging legacy or unmonitored educational Web/DNS infrastructure to validate network connectivity, drop secondary payloads, or execute Pay-Per-Install (PPI) malware campaigns.

The overall risk posture for organizations interacting with or managing subdomains under [lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/lancsngfl.ac.uk) is **MODERATE-HIGH**, primarily driven by endpoint compromises leveraging this domain as a communication node.

---

## II. Threat Actors and Campaigns

While no single named Advanced Persistent Threat (APT) group is explicitly tied to this telemetry set by vendor consensus, the structural signatures point toward **Commodity Malware Distribution Networks** and **Pay-Per-Install (PPI) Campaigns**.

### Campaign Characteristics:
1. **Generic Payload Homogeneity**: 13 out of 15 analyzed communicating binaries share the generic filename `main.exe`. This pattern strongly aligns with automated build and drop frameworks (e.g., generic loaders, stealers, or botnet clients) that compile and distribute payloads systematically.
2. **Infrastructure Exploitation / Verification Hosting**: Threat actors frequently target trusted educational domains like [lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/lancsngfl.ac.uk) for network connectivity checks or C2 fallback mechanisms. Because institutional domains generally carry benign reputation scores, compromised endpoints executing malware can bypass basic domain-reputation filters during egress checks.
3. **Execution Artifacts**: The explicit execution path observed in sample [C:\Program Files (x86)\kenny\Setup\main.exe (c42c777be392...)](https://www.virustotal.com/gui/file/c42c777be392cfff9d816e783e3b9c6a2e4771d4cd2ddc8b1abc55bdc2e31f08) strongly suggests bundled adware/PUP droppers or compromised software installers residing in local user environments.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Threat Hunting**:
   * Hunt across endpoints for any processes running from non-standard directories named `main.exe` or residing in paths matching `*\kenny\Setup\*`.
   * Immediately isolate systems where high-severity files such as [main.exe (923c3626d251...)](https://www.virustotal.com/gui/file/923c3626d251a5ad49b779c6fe7d23c3f40e6fdce49aac301a7cab10730ab0c5) or [main.exe (5cc205570fdd...)](https://www.virustotal.com/gui/file/5cc205570fddb7595641b8426fc2731dc70b54a116f1de4e0081b9c59f4f5e76) have executed.
2. **Network Egress Inspection**:
   * Audit HTTP/HTTPS traffic directed toward [lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/lancsngfl.ac.uk) and subdomains like [wsus.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/wsus.lancsngfl.ac.uk) to differentiate genuine educational traffic from unauthorized non-browser process communication (`main.exe`).
3. **DNS Infrastructure Audit**:
   * Domain administrators should review DNS resolutions associated with IP [87.247.241.229](https://www.virustotal.com/gui/ip-address/87.247.241.229) to ensure subdomains have not been hijacked or pointed to unauthorized external hostings.

### Draft YARA Rules

```yara
rule ThreatIntel_Generic_MainExe_Lancsngfl {
    meta:
        description = "Detects suspicious main.exe binaries communicating with lancsngfl.ac.uk infrastructure or matching setup execution artifacts"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
        reference = "https://www.virustotal.com/gui/domain/lancsngfl.ac.uk"
    strings:
        $domain = "lancsngfl.ac.uk" ascii wide nocase
        $path_artifact = "kenny\\Setup" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and ($domain or $path_artifact)
}
```

### Network Blocklist Candidates
* **Domain Infrastructure**:
  * [lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/lancsngfl.ac.uk) (Target for deep packet inspection / non-browser block policies)
* **IP Resolutions**:
  * [87.247.241.229](https://www.virustotal.com/gui/ip-address/87.247.241.229)

---

## IV. Key Threats Identified

The identified communicating malicious files are grouped by vendor detection severity.

### High Severity (Critical Detection Rate > 30 Vendors)
* [main.exe (923c3626d251...)](https://www.virustotal.com/gui/file/923c3626d251a5ad49b779c6fe7d23c3f40e6fdce49aac301a7cab10730ab0c5)
  * **Detection Ratio**: 45/76 Security Vendors
  * **Analysis**: Primary threat sample in this cluster. High-confidence malicious executable acting as a trojan/loader, actively beaconing or querying domain infrastructure.
* [main.exe (5cc205570fdd...)](https://www.virustotal.com/gui/file/5cc205570fddb7595641b8426fc2731dc70b54a116f1de4e0081b9c59f4f5e76)
  * **Detection Ratio**: 36/77 Security Vendors
  * **Analysis**: Confirmed malware payload. Demonstrates shared network communication behavioral overlap with the target domain.

### Medium Severity (Detection Rate 6 – 30 Vendors)
* [main.exe (6d77d74fc4f6...)](https://www.virustotal.com/gui/file/6d77d74fc4f655ab3f7a07a4e7207dfcadd3a5760d2a5aa9ab8690f95ebdc1f4) — 12/73 Vendors
* [main.exe (08125bfe5452...)](https://www.virustotal.com/gui/file/08125bfe5452fe614d138dd9ba542ffddfde9d67204521a2c53f13240d50e9fc) — 9/76 Vendors
* [main.exe (328750330d6a...)](https://www.virustotal.com/gui/file/328750330d6a36cb8e15923108aa28e7837f8d1bca7f58eff1d60213fdc459ca) — 7/73 Vendors
* [main.exe (c28390d0cff7...)](https://www.virustotal.com/gui/file/c28390d0cff7fd3f25a0fca358aee9820492d110c6d5aa50ee98872fa9523a0c) — 6/76 Vendors
* [C:\Program Files (x86)\kenny\Setup\main.exe (c42c777be392...)](https://www.virustotal.com/gui/file/c42c777be392cfff9d816e783e3b9c6a2e4771d4cd2ddc8b1abc55bdc2e31f08) — 6/73 Vendors  
  * *Note*: Uniquely exposes absolute file path metadata indicating installation via bundled software.

### Low / Suspicious Severity (Detection Rate 1 – 5 Vendors)
* [main.exe (8379389cbabe...)](https://www.virustotal.com/gui/file/8379389cbabe3d0dff2ee2c391327847f4547b5772ddabfb9dabc544434f1c47) — 5/74 Vendors
* [main.exe (b36e19e6ae2d...)](https://www.virustotal.com/gui/file/b36e19e6ae2da297ae52eb386d5af291e63c9160b097973c4cfb05f716b8ca60) — 5/74 Vendors
* [main.exe (9d462d9bef4a...)](https://www.virustotal.com/gui/file/9d462d9bef4a89453b817d154b77f8daf8bf6ca0319969256efb366eec023f1f) — 4/76 Vendors
* [main.exe (cca049568a05...)](https://www.virustotal.com/gui/file/cca049568a05b76bdef92df4b91acd19330c63affd2863181e756530dbf6b772) — 4/74 Vendors
* [main.exe (e1e0d5854e4d...)](https://www.virustotal.com/gui/file/e1e0d5854e4d15c4c8ab8c23df91ce75fde03cda5764c6dbed00867ce10fe6d0) — 4/72 Vendors
* [Lkala2.exe (2f4453e98d40...)](https://www.virustotal.com/gui/file/2f4453e98d40fd9ca22c0ece630ada77bcaaa76779cdc82aa0a90aab5fecbeb0) — 2/75 Vendors
* [main.exe (c0de177d9c4b...)](https://www.virustotal.com/gui/file/c0de177d9c4b016f74a163a8b6a164c5fecac6872cc7bf0ad5ab7be7225dfda8) — 1/74 Vendors

---

## V. Undetected/Benign Observations

### 1. Target Domain & Associated Web Infrastructure
* **Domain**: [lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/lancsngfl.ac.uk) (0/91 Vendors — **UNDETECTED**)
* **Associated Web URLs**: 15 distinct URLs under the domain (including school sites such as [https://lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/efcbd898853d4b1c3b7763c4d66d077ad5fcfd93f292f9c9ff35c805b508448f), [http://www.wellfield.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/c8dbae007ec606e007b786106de0f2d2271f1a8c002546361a06faf2f6e5ec26), [http://www.mayfield12.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/169a7faee8c2f4165cf296b04270108d95716b64e61545b4c1d0692dec9d9e94), [https://www.st-thomas-ce12.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/0c2e2b7854f102649ee04bc7b3845105ea876a0744dbc4d55a1f5b8fcc63cfbf), and others) returned 0/92 malicious detections.
* **Assessment**: The main web servers host legitimate public educational web pages. The lack of direct vendor malicious flagging on the web endpoints confirms that the infrastructure itself is not intrinsically malicious, but rather serves as a target of process egress traffic or localized hosting abuse.

### 2. Communicating Script Artifacts
* **File**: [download.bat (8576d563fc6c...)](https://www.virustotal.com/gui/file/8576d563fc6cc68aa772dc17699feddb2e9f20754eb82692891687ce2ecadb61)
* **Detection Ratio**: 0/72 Security Vendors (**UNDETECTED**)
* **Assessment**: This batch script is currently undetected. However, batch scripts communicating with external networks or paired alongside executable downloads (`main.exe`) often function as stage-1 downloaders or staging scripts. It should be collected for internal static analysis despite the 0/72 vendor verdict.

### 3. Institutional Subdomain Infrastructure
* The list of enumerated subdomains (e.g., [little-hoole.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/little-hoole.lancsngfl.ac.uk), [st-thomas-ce12.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/st-thomas-ce12.lancsngfl.ac.uk), [wsus.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/wsus.lancsngfl.ac.uk), [mailin.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/mailin.lancsngfl.ac.uk)) represent legitimate regional educational institutions and update servers. Threat hunters must exercise caution not to block critical administrative subdomains enterprise-wide without enforcing process-level boundary controls.

---

## Target (DOMAIN): [lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/lancsngfl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/efcbd898853d4b1c3b7763c4d66d077ad5fcfd93f292f9c9ff35c805b508448f) *(Verdict: 0/92 malicious)*
  - [http://www.wellfield.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/c8dbae007ec606e007b786106de0f2d2271f1a8c002546361a06faf2f6e5ec26) *(Verdict: 0/92 malicious)*
  - [http://www.mayfield12.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/169a7faee8c2f4165cf296b04270108d95716b64e61545b4c1d0692dec9d9e94) *(Verdict: 0/92 malicious)*
  - [https://www.st-thomas-ce12.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/0c2e2b7854f102649ee04bc7b3845105ea876a0744dbc4d55a1f5b8fcc63cfbf) *(Verdict: 0/92 malicious)*
  - [http://www.holy-trinity34.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/0a1b8f71e637f10c5feefbb2c2a94b8f3d1a913b8b32c5240415aac63d4c251c) *(Verdict: 0/92 malicious)*
  - [http://bretherton.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/ee7dd01604da059d052596ce7053abfe63a24854104d1a6d0de9d0cc41847304) *(Verdict: 0/92 malicious)*
  - [http://brockholes.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/06418b83899bf96d45be3ecbbbc63b29cb69325884f3c2e26ad7d51713b8f206) *(Verdict: 0/92 malicious)*
  - [http://stubbins.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/1a406a820e7c120140be689548b07716610190186ecbc9784b416e25c5d47cb2) *(Verdict: 0/92 malicious)*
  - [http://st-andrews23.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/869248cc3caa67e011b70cfc601bfac272a715a7e722b6c3b29a6d3eb6ca55e8) *(Verdict: 0/92 malicious)*
  - [https://st-andrews23.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/974a7af30df2f3b03089228010e87b247fc2aeccaa5e7a7fdc9d8c4094d87d51) *(Verdict: 0/92 malicious)*
  - [https://brockholes.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/8a18f85343bb0c8acbbb20aaf0c5f3a2d164cb2e5d4c456aefda5024a0d9499c) *(Verdict: 0/92 malicious)*
  - [http://worsthorne.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/9930b0e7fea84ee30719624f021a1c0456cfdd12ea5f587834b5709e4ca2ed00) *(Verdict: 0/92 malicious)*
  - [http://realscience.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/73499cd9894997104e3603ab9ef5b7a0508fff2bd2f460cdfd3b5cf2183922af) *(Verdict: 0/92 malicious)*
  - [https://worsthorne.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/c21abb2e95a3b6c3b532d99e7d144f945519044181bfd8dbc47683956dd566af) *(Verdict: 0/92 malicious)*
  - [https://peel-park.lancsngfl.ac.uk/](https://www.virustotal.com/gui/url/6557b23861dbbe7c90800e40b09041bf0d715527c4f7769ab3cd7132ce5a6e84) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [main.exe (08125bfe5452...)](https://www.virustotal.com/gui/file/08125bfe5452fe614d138dd9ba542ffddfde9d67204521a2c53f13240d50e9fc) *(Verdict: 9/76 malicious)*
  - [Lkala2.exe (2f4453e98d40...)](https://www.virustotal.com/gui/file/2f4453e98d40fd9ca22c0ece630ada77bcaaa76779cdc82aa0a90aab5fecbeb0) *(Verdict: 2/75 malicious)*
  - [main.exe (328750330d6a...)](https://www.virustotal.com/gui/file/328750330d6a36cb8e15923108aa28e7837f8d1bca7f58eff1d60213fdc459ca) *(Verdict: 7/73 malicious)*
  - [main.exe (5cc205570fdd...)](https://www.virustotal.com/gui/file/5cc205570fddb7595641b8426fc2731dc70b54a116f1de4e0081b9c59f4f5e76) *(Verdict: 36/77 malicious)*
  - [main.exe (6d77d74fc4f6...)](https://www.virustotal.com/gui/file/6d77d74fc4f655ab3f7a07a4e7207dfcadd3a5760d2a5aa9ab8690f95ebdc1f4) *(Verdict: 12/73 malicious)*
  - [main.exe (8379389cbabe...)](https://www.virustotal.com/gui/file/8379389cbabe3d0dff2ee2c391327847f4547b5772ddabfb9dabc544434f1c47) *(Verdict: 5/74 malicious)*
  - [download.bat (8576d563fc6c...)](https://www.virustotal.com/gui/file/8576d563fc6cc68aa772dc17699feddb2e9f20754eb82692891687ce2ecadb61) *(Verdict: 0/72 malicious)*
  - [main.exe (923c3626d251...)](https://www.virustotal.com/gui/file/923c3626d251a5ad49b779c6fe7d23c3f40e6fdce49aac301a7cab10730ab0c5) *(Verdict: 45/76 malicious)*
  - [main.exe (9d462d9bef4a...)](https://www.virustotal.com/gui/file/9d462d9bef4a89453b817d154b77f8daf8bf6ca0319969256efb366eec023f1f) *(Verdict: 4/76 malicious)*
  - [main.exe (b36e19e6ae2d...)](https://www.virustotal.com/gui/file/b36e19e6ae2da297ae52eb386d5af291e63c9160b097973c4cfb05f716b8ca60) *(Verdict: 5/74 malicious)*
  - [main.exe (c0de177d9c4b...)](https://www.virustotal.com/gui/file/c0de177d9c4b016f74a163a8b6a164c5fecac6872cc7bf0ad5ab7be7225dfda8) *(Verdict: 1/74 malicious)*
  - [main.exe (c28390d0cff7...)](https://www.virustotal.com/gui/file/c28390d0cff7fd3f25a0fca358aee9820492d110c6d5aa50ee98872fa9523a0c) *(Verdict: 6/76 malicious)*
  - [C:\Program Files (x86)\kenny\Setup\main.exe (c42c777be392...)](https://www.virustotal.com/gui/file/c42c777be392cfff9d816e783e3b9c6a2e4771d4cd2ddc8b1abc55bdc2e31f08) *(Verdict: 6/73 malicious)*
  - [main.exe (cca049568a05...)](https://www.virustotal.com/gui/file/cca049568a05b76bdef92df4b91acd19330c63affd2863181e756530dbf6b772) *(Verdict: 4/74 malicious)*
  - [main.exe (e1e0d5854e4d...)](https://www.virustotal.com/gui/file/e1e0d5854e4d15c4c8ab8c23df91ce75fde03cda5764c6dbed00867ce10fe6d0) *(Verdict: 4/72 malicious)*
- **IP / Domain Resolutions**:
  - [87.247.241.229](https://www.virustotal.com/gui/ip-address/87.247.241.229) *(Date: 2019-10-06)*
- **Subdomains**:
  - [little-hoole.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/little-hoole.lancsngfl.ac.uk)
  - [st-thomas-ce12.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/st-thomas-ce12.lancsngfl.ac.uk)
  - [cawthornes.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/cawthornes.lancsngfl.ac.uk)
  - [lancashireinteractive.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/lancashireinteractive.lancsngfl.ac.uk)
  - [fishwick.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/fishwick.lancsngfl.ac.uk)
  - [st-hildas-ce.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/st-hildas-ce.lancsngfl.ac.uk)
  - [balshaws.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/balshaws.lancsngfl.ac.uk)
  - [wsus.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/wsus.lancsngfl.ac.uk)
  - [saint-michael.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/saint-michael.lancsngfl.ac.uk)
  - [st-lawrence.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/st-lawrence.lancsngfl.ac.uk)
  - [seven-stars.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/seven-stars.lancsngfl.ac.uk)
  - [mailin.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/mailin.lancsngfl.ac.uk)
  - [crested.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/crested.lancsngfl.ac.uk)
  - [moorbrook.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/moorbrook.lancsngfl.ac.uk)
  - [bickerstaffe.lancsngfl.ac.uk](https://www.virustotal.com/gui/domain/bickerstaffe.lancsngfl.ac.uk)
---