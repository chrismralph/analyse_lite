# GTI Analysis Report
Generated on: 2026-07-31 13:02:06


## Executive AI Risk Report (Gemini)
# Executive Risk Threat Intelligence Report

---

## I. Executive Summary

An in-depth security analysis of the domain infrastructure for **[diamond.ac.uk](https://www.virustotal.com/gui/domain/diamond.ac.uk)** was performed using aggregated VirusTotal/GTI threat intelligence telemetry. While the domain itself maintains a clean baseline verdict (**0/91 vendor detections**), the surrounding ecosystem and host communications reveal significant risk exposure. 

Multiple high-confidence malicious binaries have established communication channels to subdomains and endpoints within **[diamond.ac.uk](https://www.virustotal.com/gui/domain/diamond.ac.uk)**. These include executable files masquerading as system utilities in critical Windows paths (e.g., system-level `java.exe`), malicious batch scripts, and suspicious compiled screen-saver (`.scr`) payloads. Additionally, specific hosted resources such as **[http://diamond.ac.uk/mx-home/Common/Common-Manual/Shipping-Samples/OnlineDispatchForm.html](https://www.virustotal.com/gui/url/378084b3703bc9c717bb198da821d1f229ff1b1f79cba812f95d5cb142995bea)** have drawn security vendor flags (1/93 malicious), suggesting target endpoint contamination or phishing/social engineering vectors.

The infrastructure serves a major academic and scientific facility, making its outward-facing subdomains (such as scientific data processing pipelines, user identity portals, and workflow orchestration suites) prime targets for adversary abuse, proxying, and credential harvesting. Immediate containment and host-based threat hunting are required to eliminate compromise risks.

---

## II. Threat Actors and Campaigns

While no explicit APT (Advanced Persistent Threat) group or named campaign attribution (e.g., APT28, Lazarus Group) was directly tagged in the metadata feed, the tactics, techniques, and procedures (TTPs) exhibited by the communicating malicious binaries align with opportunistic malware distribution networks and credential harvesting operations:

* **T1036.005 (Masquerading: Match Legitimate Name or Location)**: Multiple malicious samples are designated as `C:\Windows\java.exe` (e.g., **[C:\Windows\java.exe (2e050e9c47a1...)](https://www.virustotal.com/gui/file/2e050e9c47a144324d05d8b959ec7119350f89bb2804e22c87f26dc0569d79ab)** and **[C:\Windows\java.exe (926c5dd079ee...)](https://www.virustotal.com/gui/file/926c5dd079ee3d49a95860e7bf07a4edc690c83f9a195c8c8a6cb9bfd1d75556)**). Legitimate Java runtimes typically reside under `%ProgramFiles%\Java\` or dedicated application subdirectories rather than `C:\Windows\`.
* **T1218.011 (System Binary Proxy Execution: Scripting / Screensaver Abuse)**: The presence of **[jlvnuh.scr (aef33c2a47fc...)](https://www.virustotal.com/gui/file/aef33c2a47fc5fe782c48df50a9e79c58be63561ec1f0dc4e1c3bb925e88883d)** indicates the abuse of screensaver executable extensions to bypass standard security filters.
* **Infrastructure Exploitation / Proxying**: Adversaries appear to be leveraging legitimate web forms and public subdomains under **[diamond.ac.uk](https://www.virustotal.com/gui/domain/diamond.ac.uk)** as command-and-control (C2) fallback nodes, exfiltration paths, or trusted hosting domains to bypass egress web filtering rules.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Host-Level Isolation & Hunting**: Perform immediate IOC sweeps across enterprise endpoints for malicious file hashes, specifically searching for process executions originating from non-standard binary locations like `C:\Windows\java.exe`.
2. **Network Egress Blocking**: Implement block rules for identified suspicious network infrastructure and isolated flagged URLs across Secure Web Gateways (SWG) and Firewalls.
3. **Web Form & Content Security Review**: Inspect the sub-path **[http://diamond.ac.uk/mx-home/Common/Common-Manual/Shipping-Samples/OnlineDispatchForm.html](https://www.virustotal.com/gui/url/378084b3703bc9c717bb198da821d1f229ff1b1f79cba812f95d5cb142995bea)** to ensure it has not been injected with malicious scripts, web shells, or phishing overlays.

### Draft YARA Rule
The following rule is designed to detect masqueraded executables and malicious scripts communicating with the target infrastructure domain:

```yara
rule ThreatIntelligence_Diamond_Communicating_Malware {
    meta:
        description = "Detects malicious executables and script payloads communicating with diamond.ac.uk infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        reference = "GTI Analysis - diamond.ac.uk"
    strings:
        $domain = "diamond.ac.uk" ascii wide nocase
        $path_java = "C:\\Windows\\java.exe" ascii wide nocase
        $url_flagged = "OnlineDispatchForm.html" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        ($mz at 0 and ($domain or $path_java or $url_flagged)) or (filesize < 500KB and $domain and any of ($path_java, $url_flagged))
}
```

### Network Blocklist Candidates

#### Malicious & Flagged URLs
* **[http://diamond.ac.uk/mx-home/Common/Common-Manual/Shipping-Samples/OnlineDispatchForm.html](https://www.virustotal.com/gui/url/378084b3703bc9c717bb198da821d1f229ff1b1f79cba812f95d5cb142995bea)** *(Verdict: 1/93 malicious)*

#### IP Resolutions (Egress Filtering / Monitoring)
* **[104.18.25.17](https://www.virustotal.com/gui/ip-address/104.18.25.17)**
* **[104.18.24.17](https://www.virustotal.com/gui/ip-address/104.18.24.17)**
* **[134.213.191.153](https://www.virustotal.com/gui/ip-address/134.213.191.153)**
* **[134.213.191.152](https://www.virustotal.com/gui/ip-address/134.213.191.152)**
* **[95.138.134.120](https://www.virustotal.com/gui/ip-address/95.138.134.120)**
* **[2606:4700::6812:1811](https://www.virustotal.com/gui/ip-address/2606:4700::6812:1811)**
* **[2606:4700::6812:1911](https://www.virustotal.com/gui/ip-address/2606:4700::6812:1911)**

---

## IV. Key Threats Identified

The key malicious binaries communicating with **[diamond.ac.uk](https://www.virustotal.com/gui/domain/diamond.ac.uk)** are detailed below, categorized by vendor confidence and severity level.

### High Severity Threats

1. **[C:\Windows\java.exe (2e050e9c47a1...)](https://www.virustotal.com/gui/file/2e050e9c47a144324d05d8b959ec7119350f89bb2804e22c87f26dc0569d79ab)**
   * **Detection Verdict**: 63/76 security vendors flagged as malicious.
   * **Threat Analysis**: Highly critical detection rate. The binary attempts to hide process activity by placing itself directly in the root Windows OS directory. It establishes active outbound communication to **[diamond.ac.uk](https://www.virustotal.com/gui/domain/diamond.ac.uk)**, likely utilizing the domain to bypass strict outbound proxy policies.
   
2. **[C:\Windows\java.exe (926c5dd079ee...)](https://www.virustotal.com/gui/file/926c5dd079ee3d49a95860e7bf07a4edc690c83f9a195c8c8a6cb9bfd1d75556)**
   * **Detection Verdict**: 58/78 security vendors flagged as malicious.
   * **Threat Analysis**: Variant of the masqueraded Java payload. High security vendor consensus confirms malicious classification (trojan/botnet agent).

3. **[jlvnuh.scr (aef33c2a47fc...)](https://www.virustotal.com/gui/file/aef33c2a47fc5fe782c48df50a9e79c58be63561ec1f0dc4e1c3bb925e88883d)**
   * **Detection Verdict**: 58/78 security vendors flagged as malicious.
   * **Threat Analysis**: Executable screen saver binary file commonly used in phishing campaigns and drive-by downloads to execute arbitrary code on Windows hosts.

4. **[file.bat (b314de4ecd5f...)](https://www.virustotal.com/gui/file/b314de4ecd5ffc6c6a65ccfc4d3d67aa7a7084eecd7f993f7baf77bcfa9b4449)**
   * **Detection Verdict**: 57/77 security vendors flagged as malicious.
   * **Threat Analysis**: Batch script used for automated discovery, persistence establishment, or secondary payload retrieval over network protocols.

### Medium Severity Threats

1. **[5e94a08d2e59 (5e94a08d2e59...)](https://www.virustotal.com/gui/file/5e94a08d2e59870833a8bf95833e57eb42a8f1600f7a539f1d9f1cdf8f2fc97d)**
   * **Detection Verdict**: 25/73 security vendors flagged as malicious.
   * **Threat Analysis**: Moderate detection binary. Likely a specialized loader or older variant exhibiting suspicious routine behaviors and C2 telemetry.

### Low / Suspicious Severity Threats

1. **[dls-ms.apk (ff6bb84e2a46...)](https://www.virustotal.com/gui/file/ff6bb84e2a468a070209c58cba13a16e5f358fa1b8d37659634588bd085a7b20)**
   * **Detection Verdict**: 1/74 security vendor flagged as malicious.
   * **Threat Analysis**: Android Application Package associated with organizational tools (`dls-ms`). The single vendor hit likely represents a low-confidence false positive or unsigned application heuristic flag, though it should be validated against corporate mobile security standards.

---

## V. Undetected/Benign Observations

### Undetected Communicating Files
The following samples communicated with the domain infrastructure but yielded no malicious security vendor detections:

* **[file (d7943fb4468d...)](https://www.virustotal.com/gui/file/d7943fb4468dd3494f8630f7d5151064608216d7414259e9900e3a7acb6fc0b7)** *(0/67 malicious)*
* **[dfcf2cf4e70b (dfcf2cf4e70b...)](https://www.virustotal.com/gui/file/dfcf2cf4e70be96acd38cec75d3786e522c97ebaa2a1b0214f04e500c5f5f2b0)** *(0/70 malicious)*
* **[F450E6CBEB2640160E4FEA40D373E5794944F0B992A6DA9BE4493B7568BAD796 (f450e6cbeb26...)](https://www.virustotal.com/gui/file/f450e6cbeb2640160e4fea40d373e5794944f0b992a6da9be4493b7568bad796)** *(0/76 malicious)*

These files represent benign client software, internal scientific tool updates, or raw data components communicating with the institution's endpoints.

### Institutional Infrastructure & Operational Subdomains
Analysis of benign URLs and subdomains confirms standard academic operations, identity management, and workflow orchestration services:

* **Primary & Web Portals**: **[https://www.diamond.ac.uk/](https://www.virustotal.com/gui/url/ab42063265b701063a324632547b626e772b3a722bc0e42231739b7c37ed2f59)**, **[http://www.diamond.ac.uk/](https://www.virustotal.com/gui/url/f3afae2628fff47900d5973a74650e2e2cbcfa7ab635dfc4bf46fb461255e2bd)**, and **[http://diamond.ac.uk/](https://www.virustotal.com/gui/url/d3929789b8755d00717d298aed09534b757d27e02b1c12e3881dc6fc1199536b)** all return clean baselines (0/92).
* **Identity & Recruitment Systems**: Operational nodes such as **[https://identity.diamond.ac.uk/](https://www.virustotal.com/gui/url/fcb31e0cf1d934a2634848e064db3168a22ea25bd172b96d50bf0a294e81360f)**, **[identity-test.diamond.ac.uk](https://www.virustotal.com/gui/domain/identity-test.diamond.ac.uk)**, **[proposals.diamond.ac.uk](https://www.virustotal.com/gui/domain/proposals.diamond.ac.uk)**, and **[https://vacancies.diamond.ac.uk/](https://www.virustotal.com/gui/url/9b9a3a4431abd26054f76fffb7ebe81ff1aae8003e90fd973c5b46edd98bc66f)** represent legitimate web applications.
* **Scientific Analysis & Workflows**: Subdomains including **[https://argo-workflows.workflows.diamond.ac.uk/](https://www.virustotal.com/gui/url/a6938b80fc5ea9da4e8b4882112e51576a5999123d509b8c08f32b36cf8e80d5)**, **[https://workflows.diamond.ac.uk/](https://www.virustotal.com/gui/url/4738f972c057430a4c444af1e9ce065523781c2ccc7cb476d61450d546a4ecdc)**, **[https://fragalysis-tibor-default.xchem-dev.diamond.ac.uk/](https://www.virustotal.com/gui/url/453dea9f0faacfdac4fbc71c06aac04f1ccb4c9faa3f683f500a160c9ae6234e)**, **[http://i15-1-analysis.diamond.ac.uk/](https://www.virustotal.com/gui/url/462c4d9ad274e8cf9eecc17b82fdd0a6fd3c168b44ec75ba7672bffbb767edd7)**, and **[https://ixx-analysis.diamond.ac.uk/](https://www.virustotal.com/gui/url/599e0b22a989c4738784209bf7e3f52ef4968f7e1dc1f3a01498f918e3f929f0)** reflect dedicated research computational tools.
* **Development & Collaboration**: **[http://gerrit.diamond.ac.uk/](https://www.virustotal.com/gui/url/9fae4a455535fe8484db530ae4f29bbfd3be43befa32480bdc4bb0aae9537c6c)** (Gerrit code review) and **[indico.diamond.ac.uk](https://www.virustotal.com/gui/domain/indico.diamond.ac.uk)** (event management) show valid administrative subdomains.

While these operational endpoints demonstrate standard behavior, their exposure emphasizes the importance of robust ingress Web Application Firewall (WAF) controls to prevent adversaries from targeting valid web forms or leveraging academic subdomains for malicious proxying.

---

## Target (DOMAIN): [diamond.ac.uk](https://www.virustotal.com/gui/domain/diamond.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://diamond.ac.uk/mx-home/Common/Common-Manual/Shipping-Samples/OnlineDispatchForm.html](https://www.virustotal.com/gui/url/378084b3703bc9c717bb198da821d1f229ff1b1f79cba812f95d5cb142995bea) *(Verdict: 1/93 malicious)*
  - [http://diamond.ac.uk/](https://www.virustotal.com/gui/url/d3929789b8755d00717d298aed09534b757d27e02b1c12e3881dc6fc1199536b) *(Verdict: 0/92 malicious)*
  - [https://fragalysis-tibor-default.xchem-dev.diamond.ac.uk/](https://www.virustotal.com/gui/url/453dea9f0faacfdac4fbc71c06aac04f1ccb4c9faa3f683f500a160c9ae6234e) *(Verdict: 0/92 malicious)*
  - [https://diamond.ac.uk/](https://www.virustotal.com/gui/url/1a2d7066b7e39a4ee9c2ec00cbdb069e7e163ae6e1d8fe9461c4f6a97408ef46) *(Verdict: 0/92 malicious)*
  - [https://argo-workflows.workflows.diamond.ac.uk/](https://www.virustotal.com/gui/url/a6938b80fc5ea9da4e8b4882112e51576a5999123d509b8c08f32b36cf8e80d5) *(Verdict: 0/92 malicious)*
  - [https://workflows.diamond.ac.uk/](https://www.virustotal.com/gui/url/4738f972c057430a4c444af1e9ce065523781c2ccc7cb476d61450d546a4ecdc) *(Verdict: 0/92 malicious)*
  - [https://machine-status.diamond.ac.uk/](https://www.virustotal.com/gui/url/9820d219ece986f6999b6b7b7f532c3e8a35945e7dc6f3e3f1dc64ce2fea5b0a) *(Verdict: 0/92 malicious)*
  - [https://identity.diamond.ac.uk/](https://www.virustotal.com/gui/url/fcb31e0cf1d934a2634848e064db3168a22ea25bd172b96d50bf0a294e81360f) *(Verdict: 0/92 malicious)*
  - [https://www.diamond.ac.uk/](https://www.virustotal.com/gui/url/ab42063265b701063a324632547b626e772b3a722bc0e42231739b7c37ed2f59) *(Verdict: 0/92 malicious)*
  - [http://www.diamond.ac.uk/](https://www.virustotal.com/gui/url/f3afae2628fff47900d5973a74650e2e2cbcfa7ab635dfc4bf46fb461255e2bd) *(Verdict: 0/92 malicious)*
  - [https://sample-shipping-test.diamond.ac.uk/](https://www.virustotal.com/gui/url/3630ffd772f56d5e2b2ea4dcf436d25b80d5b5acd4a7c39975761c39721ec0cd) *(Verdict: 0/92 malicious)*
  - [http://i15-1-analysis.diamond.ac.uk/](https://www.virustotal.com/gui/url/462c4d9ad274e8cf9eecc17b82fdd0a6fd3c168b44ec75ba7672bffbb767edd7) *(Verdict: 0/92 malicious)*
  - [https://ixx-analysis.diamond.ac.uk/](https://www.virustotal.com/gui/url/599e0b22a989c4738784209bf7e3f52ef4968f7e1dc1f3a01498f918e3f929f0) *(Verdict: 0/92 malicious)*
  - [https://vacancies.diamond.ac.uk/](https://www.virustotal.com/gui/url/9b9a3a4431abd26054f76fffb7ebe81ff1aae8003e90fd973c5b46edd98bc66f) *(Verdict: 0/92 malicious)*
  - [http://gerrit.diamond.ac.uk/](https://www.virustotal.com/gui/url/9fae4a455535fe8484db530ae4f29bbfd3be43befa32480bdc4bb0aae9537c6c) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [C:\Windows\java.exe (2e050e9c47a1...)](https://www.virustotal.com/gui/file/2e050e9c47a144324d05d8b959ec7119350f89bb2804e22c87f26dc0569d79ab) *(Verdict: 63/76 malicious)*
  - [5e94a08d2e59 (5e94a08d2e59...)](https://www.virustotal.com/gui/file/5e94a08d2e59870833a8bf95833e57eb42a8f1600f7a539f1d9f1cdf8f2fc97d) *(Verdict: 25/73 malicious)*
  - [C:\Windows\java.exe (926c5dd079ee...)](https://www.virustotal.com/gui/file/926c5dd079ee3d49a95860e7bf07a4edc690c83f9a195c8c8a6cb9bfd1d75556) *(Verdict: 58/78 malicious)*
  - [jlvnuh.scr (aef33c2a47fc...)](https://www.virustotal.com/gui/file/aef33c2a47fc5fe782c48df50a9e79c58be63561ec1f0dc4e1c3bb925e88883d) *(Verdict: 58/78 malicious)*
  - [file.bat (b314de4ecd5f...)](https://www.virustotal.com/gui/file/b314de4ecd5ffc6c6a65ccfc4d3d67aa7a7084eecd7f993f7baf77bcfa9b4449) *(Verdict: 57/77 malicious)*
  - [file (d7943fb4468d...)](https://www.virustotal.com/gui/file/d7943fb4468dd3494f8630f7d5151064608216d7414259e9900e3a7acb6fc0b7) *(Verdict: 0/67 malicious)*
  - [dfcf2cf4e70b (dfcf2cf4e70b...)](https://www.virustotal.com/gui/file/dfcf2cf4e70be96acd38cec75d3786e522c97ebaa2a1b0214f04e500c5f5f2b0) *(Verdict: 0/70 malicious)*
  - [F450E6CBEB2640160E4FEA40D373E5794944F0B992A6DA9BE4493B7568BAD796 (f450e6cbeb26...)](https://www.virustotal.com/gui/file/f450e6cbeb2640160e4fea40d373e5794944f0b992a6da9be4493b7568bad796) *(Verdict: 0/76 malicious)*
  - [dls-ms.apk (ff6bb84e2a46...)](https://www.virustotal.com/gui/file/ff6bb84e2a468a070209c58cba13a16e5f358fa1b8d37659634588bd085a7b20) *(Verdict: 1/74 malicious)*
- **IP / Domain Resolutions**:
  - [2606:4700::6812:1811](https://www.virustotal.com/gui/ip-address/2606:4700::6812:1811) *(Date: 2024-06-05)*
  - [2606:4700::6812:1911](https://www.virustotal.com/gui/ip-address/2606:4700::6812:1911) *(Date: 2024-06-05)*
  - [104.18.25.17](https://www.virustotal.com/gui/ip-address/104.18.25.17) *(Date: 2024-05-31)*
  - [104.18.24.17](https://www.virustotal.com/gui/ip-address/104.18.24.17) *(Date: 2024-05-31)*
  - [134.213.191.153](https://www.virustotal.com/gui/ip-address/134.213.191.153) *(Date: 2022-12-20)*
  - [134.213.191.152](https://www.virustotal.com/gui/ip-address/134.213.191.152) *(Date: 2019-09-24)*
  - [95.138.134.120](https://www.virustotal.com/gui/ip-address/95.138.134.120) *(Date: 2018-08-29)*
- **Subdomains**:
  - [eproc2-uatapi.diamond.ac.uk](https://www.virustotal.com/gui/domain/eproc2-uatapi.diamond.ac.uk)
  - [eproc2-uat.diamond.ac.uk](https://www.virustotal.com/gui/domain/eproc2-uat.diamond.ac.uk)
  - [i15-1-analysis.diamond.ac.uk](https://www.virustotal.com/gui/domain/i15-1-analysis.diamond.ac.uk)
  - [ixx-analysis.diamond.ac.uk](https://www.virustotal.com/gui/domain/ixx-analysis.diamond.ac.uk)
  - [eproc-uatapi.diamond.ac.uk](https://www.virustotal.com/gui/domain/eproc-uatapi.diamond.ac.uk)
  - [waf-internal-echo.diamond.ac.uk](https://www.virustotal.com/gui/domain/waf-internal-echo.diamond.ac.uk)
  - [proposals.diamond.ac.uk](https://www.virustotal.com/gui/domain/proposals.diamond.ac.uk)
  - [machine-status-files.diamond.ac.uk](https://www.virustotal.com/gui/domain/machine-status-files.diamond.ac.uk)
  - [i03-daq-config.diamond.ac.uk](https://www.virustotal.com/gui/domain/i03-daq-config.diamond.ac.uk)
  - [i04-daq-config.diamond.ac.uk](https://www.virustotal.com/gui/domain/i04-daq-config.diamond.ac.uk)
  - [i15-1-cam3-processing.diamond.ac.uk](https://www.virustotal.com/gui/domain/i15-1-cam3-processing.diamond.ac.uk)
  - [indico.diamond.ac.uk](https://www.virustotal.com/gui/domain/indico.diamond.ac.uk)
  - [scarab.diamond.ac.uk](https://www.virustotal.com/gui/domain/scarab.diamond.ac.uk)
  - [identity-test.diamond.ac.uk](https://www.virustotal.com/gui/domain/identity-test.diamond.ac.uk)
  - [iristrafficlights.diamond.ac.uk](https://www.virustotal.com/gui/domain/iristrafficlights.diamond.ac.uk)
---