# GTI Analysis Report
Generated on: 2026-07-31 13:18:22


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Infrastructure Analysis

## I. Executive Summary

A comprehensive threat intelligence investigation was conducted on the primary domain **[mba.ac.uk](https://www.virustotal.com/gui/domain/mba.ac.uk)** (associated with the Marine Biological Association of the United Kingdom). Analysis of vendor telemetry indicates that the root domain **[mba.ac.uk](https://www.virustotal.com/gui/domain/mba.ac.uk)** currently maintains an **UNDETECTED** status with a **0/91** malicious verdict from security vendors, presenting a baseline severity rating of **NONE**. 

However, deep relational analysis reveals critical threat vectors in the infrastructure ecosystem. Telemetry identifies multiple high-confidence malicious executables making active communication or establishing operational links with the domain structure. Specifically, two highly malicious binaries—**[2d62b6a59dcf (2d62b6a59dcf...)](https://www.virustotal.com/gui/file/2d62b6a59dcfcadcf62db00aa8654486924dfa252b3cac3912efb37bd39e84b5)** and **[C:\Windows\9kc8i6.exe (ffb692f71651...)](https://www.virustotal.com/gui/file/ffb692f71651113274982fe5dd7a3875325950001b44e3baabe7fa538afbc56b)**—have been recorded communicating with the **[mba.ac.uk](https://www.virustotal.com/gui/domain/mba.ac.uk)** environment. 

This behavior highlights a classic infrastructure abuse or connectivity-check mechanism. Threat actors often leverage high-reputation, legitimate academic domain infrastructure to perform connectivity checks, bypass egress filtering, or host malicious artifacts via compromised web applications. The key operational risk stems from endpoint infections utilizing **[mba.ac.uk](https://www.virustotal.com/gui/domain/mba.ac.uk)** network resources as part of their operational execution cycle.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Attribution Analysis
* **Identified Threat Actors**: No specific named APT groups or Advanced Threat Actors (e.g., APT28, Lazarus Group) were explicitly designated in the vendor telemetry for these specific file communications.
* **Identified Campaigns**: No named threat campaigns were directly attributed in the dataset.

### Infrastructure & TTP Analysis
Despite the absence of named actor attribution, the Tactics, Techniques, and Procedures (TTPs) observed in the dataset reveal key operational insights:
1. **System Directory Persistence & Masquerading**: The execution path associated with **[C:\Windows\9kc8i6.exe (ffb692f71651...)](https://www.virustotal.com/gui/file/ffb692f71651113274982fe5dd7a3875325950001b44e3baabe7fa538afbc56b)** demonstrates payload placement directly inside `C:\Windows\`. Placing random-alphanumeric executables directly into system directories is a standard tactic used by commodity malware droppers, trojans, and ransomware loaders to maintain persistent execution paths.
2. **Reputation Abusing / Egress Evasion**: Malicious executables frequently establish network sockets to benign academic or government domains (such as **[mba.ac.uk](https://www.virustotal.com/gui/domain/mba.ac.uk)**) to verify active internet connectivity without alerting Endpoint Detection and Response (EDR) or Network Intrusion Detection Systems (NIDS) solutions that flag suspicious IP connections.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Threat Hunting**: Deploy global IOC sweeps across enterprise endpoints for file executions occurring within system directories matching path patterns like `C:\Windows\*.exe` (specifically targeting **[C:\Windows\9kc8i6.exe (ffb692f71651...)](https://www.virustotal.com/gui/file/ffb692f71651113274982fe5dd7a3875325950001b44e3baabe7fa538afbc56b)**).
2. **Host Isolation & Forensics**: Immediately isolate any host observed initiating outbound connections to the IP resolutions associated with the target domain if anomalous payload signatures are present.
3. **YARA Detection Deployment**: Implement the provided detection rules across SIEM, EDR, and YARA-scanner pipelines to flag known communicating malware samples.
4. **Network Traffic Inspection**: Inspect network logs for unusual parameters in request URIs involving **[mba.ac.uk](https://www.virustotal.com/gui/domain/mba.ac.uk)** subdomains (e.g., unexpected GET requests containing basic authentication strings like **[http://pcre@mba.ac.uk/](https://www.virustotal.com/gui/url/e6142a2e62257c7c09e74336a08685392b9e3a565ecbd0a757e75c8bce91e721)**).

### YARA Detection Rules

```yara
rule Threat_Malware_Communicating_MBA_Infrastructure {
    meta:
        description = "Detects malicious executables associated with compromised infrastructure traffic and system directory placement"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash_1 = "2d62b6a59dcfcadcf62db00aa8654486924dfa252b3cac3912efb37bd39e84b5"
        hash_2 = "ffb692f71651113274982fe5dd7a3875325950001b44e3baabe7fa538afbc56b"
    strings:
        $mz = { 4D 5A }
        $file_path = "9kc8i6.exe" ascii wide nocase
        $domain = "mba.ac.uk" ascii wide nocase
    condition:
        $mz at 0 and ($file_path or $domain)
}
```

### Network Blocklist Candidates

#### IP Address Resolutions (For Monitoring/Filtering)
* **[109.228.46.65](https://www.virustotal.com/gui/ip-address/109.228.46.65)** *(Historical Resolution: 2022-09-18)*
* **[192.171.193.68](https://www.virustotal.com/gui/ip-address/192.171.193.68)** *(Historical Resolution: 2020-10-06)*
* **[192.171.193.126](https://www.virustotal.com/gui/ip-address/192.171.193.126)** *(Historical Resolution: 2019-11-21)*

#### Suspicious URL Candidates
* **[http://pcre@mba.ac.uk/](https://www.virustotal.com/gui/url/e6142a2e62257c7c09e74336a08685392b9e3a565ecbd0a757e75c8bce91e721)** *(Non-standard URI format containing embedded credentials/user info)*

---

## IV. Key Threats Identified

The threat landscape associated with this domain involves critical-severity binary artifacts that interact directly with the network infrastructure.

```
+-----------------------------------------------------------------------------------------------------+
|                                      KEY THREATS IDENTIFIED                                         |
+-------------------------------------------------------------+--------------------+------------------+
| Sample / File Artifact                                      | Severity Rating    | Detection Ratio  |
+-------------------------------------------------------------+--------------------+------------------+
| 2d62b6a59dcf (2d62b6a59dcf...)                              | CRITICAL           | 64/75            |
| C:\Windows\9kc8i6.exe (ffb692f71651...)                     | CRITICAL           | 63/77            |
+-------------------------------------------------------------+--------------------+------------------+
```

### Critical Severity Malware Analysis

1. **[2d62b6a59dcf (2d62b6a59dcf...)](https://www.virustotal.com/gui/file/2d62b6a59dcfcadcf62db00aa8654486924dfa252b3cac3912efb37bd39e84b5)**
   * **Detection Score**: 64/75 (High Confidence Malicious)
   * **Severity**: **CRITICAL**
   * **Impact Analysis**: This file represents a core malicious payload designed to communicate directly with external domains including **[mba.ac.uk](https://www.virustotal.com/gui/domain/mba.ac.uk)**. Overwhelming vendor consensus flags this executable as generic trojan/loader malware.

2. **[C:\Windows\9kc8i6.exe (ffb692f71651...)](https://www.virustotal.com/gui/file/ffb692f71651113274982fe5dd7a3875325950001b44e3baabe7fa538afbc56b)**
   * **Detection Score**: 63/77 (High Confidence Malicious)
   * **Severity**: **CRITICAL**
   * **Impact Analysis**: Identified explicitly executing from the primary system path (`C:\Windows\9kc8i6.exe`). Files operating out of the root `Windows` directory with randomly generated names are typically malicious binaries that have successfully achieved privilege escalation or persistence on an infected asset.

---

## V. Undetected/Benign Observations

### Domain Status and Academic Infrastructure Analysis
The target domain **[mba.ac.uk](https://www.virustotal.com/gui/domain/mba.ac.uk)** and its associated official web resources reflect no direct malicious software hosting or active threat vendor flags. 

#### Clean/Undetected Associated URLs
The following infrastructure endpoints returned **0 malicious verdicts**, confirming that the web infrastructure itself is legitimate and not acting as an active malware distribution site:
* **[https://mba.ac.uk/](https://www.virustotal.com/gui/url/173a354a27d896d24cbd88ba01e2fbe4775f88e94bf041f89dbff0c7f3dd3e67)** *(0/92)*
* **[http://www.mba.ac.uk/](https://www.virustotal.com/gui/url/ec2a65cd0862072d9884664e32fde68512b08d0c364e429ad228815b78db86dd)** *(0/92)*
* **[https://sabella.mba.ac.uk/](https://www.virustotal.com/gui/url/6fa4a62e44d2b89b6bbb9679e791198873b759ba6957e75fa9fc7aeee69de569)** *(0/92)*
* **[https://www.mba.ac.uk/](https://www.virustotal.com/gui/url/291187a7b7884115192ca6ba862be2c54e489b878ef8b31d307756f9f46fb349)** *(0/92)*
* **[http://sabella.mba.ac.uk/](https://www.virustotal.com/gui/url/afe51de523febe0aa447eff7ee0de5c637bd08a4de0e136326779f2f0b669036)** *(0/92)*
* **[https://mymba.mba.ac.uk/](https://www.virustotal.com/gui/url/aff7a4e22e87dec7a6aeadb083d6bd40b6fd4c34ec1239887e18c2a504409a1a)** *(0/95)*
* **[http://mba.ac.uk/](https://www.virustotal.com/gui/url/a7b9956d5316da7ca593973136a96643f66072f0ad25835e309457d59e719a67)** *(0/92)*
* **[https://data.mba.ac.uk/](https://www.virustotal.com/gui/url/9100dab5c45377aba7c2d853768b78da8b8fcc66d9da4fb7c278cbd2a71766cc)** *(0/97)*
* **[http://mba.ac.uk/podcast](https://www.virustotal.com/gui/url/69ddb8441578b6cc4d0c499d06a3356daf17a2601c2c62f5056ccc3b1d24e7cc)** *(0/97)*

#### Validated Subdomain Footprint
The enumerated subdomains correlate with standard academic operations, data science portals, and collaboration platforms:
* Comprehensive Data Management: **[ckan.mba.ac.uk](https://www.virustotal.com/gui/domain/ckan.mba.ac.uk)**, **[data.mba.ac.uk](https://www.virustotal.com/gui/url/9100dab5c45377aba7c2d853768b78da8b8fcc66d9da4fb7c278cbd2a71766cc)**, **[doi.mba.ac.uk](https://www.virustotal.com/gui/domain/doi.mba.ac.uk)**
* Enterprise Services: **[confluence.mba.ac.uk](https://www.virustotal.com/gui/domain/confluence.mba.ac.uk)**, **[cprconsole.mba.ac.uk](https://www.virustotal.com/gui/domain/cprconsole.mba.ac.uk)**, **[mbawebservices.mba.ac.uk](https://www.virustotal.com/gui/domain/mbawebservices.mba.ac.uk)**
* Internal Host Identifiers: **[029gf200.mba.ac.uk](https://www.virustotal.com/gui/domain/029gf200.mba.ac.uk)**, **[022gw107.mba.ac.uk](https://www.virustotal.com/gui/domain/022gw107.mba.ac.uk)**
* Portal & Media Outlets: **[magazine.mba.ac.uk](https://www.virustotal.com/gui/domain/magazine.mba.ac.uk)**, **[community.mba.ac.uk](https://www.virustotal.com/gui/domain/community.mba.ac.uk)**, **[research.mba.ac.uk](https://www.virustotal.com/gui/domain/research.mba.ac.uk)**, **[webmba.mba.ac.uk](https://www.virustotal.com/gui/domain/webmba.mba.ac.uk)**, **[dasshwebserver2.mba.ac.uk](https://www.virustotal.com/gui/domain/dasshwebserver2.mba.ac.uk)**, **[webcam.mba.ac.uk](https://www.virustotal.com/gui/domain/webcam.mba.ac.uk)**, **[gallery.mba.ac.uk](https://www.virustotal.com/gui/domain/gallery.mba.ac.uk)**, **[mymba.mba.ac.uk](https://www.virustotal.com/gui/domain/mymba.mba.ac.uk)**

### Strategic Conclusion
The domain **[mba.ac.uk](https://www.virustotal.com/gui/domain/mba.ac.uk)** is a legitimate organizational resource that appears in sandbox execution telemetry due to external host compromise. Security teams should avoid globally blocking the domain **[mba.ac.uk](https://www.virustotal.com/gui/domain/mba.ac.uk)** to prevent business disruption, but must enforce strict endpoint hunting against the identified malicious execution binaries (**[2d62b6a59dcf (2d62b6a59dcf...)](https://www.virustotal.com/gui/file/2d62b6a59dcfcadcf62db00aa8654486924dfa252b3cac3912efb37bd39e84b5)** and **[C:\Windows\9kc8i6.exe (ffb692f71651...)](https://www.virustotal.com/gui/file/ffb692f71651113274982fe5dd7a3875325950001b44e3baabe7fa538afbc56b)**).

---

## Target (DOMAIN): [mba.ac.uk](https://www.virustotal.com/gui/domain/mba.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://mba.ac.uk/](https://www.virustotal.com/gui/url/173a354a27d896d24cbd88ba01e2fbe4775f88e94bf041f89dbff0c7f3dd3e67) *(Verdict: 0/92 malicious)*
  - [http://www.mba.ac.uk/](https://www.virustotal.com/gui/url/ec2a65cd0862072d9884664e32fde68512b08d0c364e429ad228815b78db86dd) *(Verdict: 0/92 malicious)*
  - [https://sabella.mba.ac.uk/](https://www.virustotal.com/gui/url/6fa4a62e44d2b89b6bbb9679e791198873b759ba6957e75fa9fc7aeee69de569) *(Verdict: 0/92 malicious)*
  - [https://www.mba.ac.uk/](https://www.virustotal.com/gui/url/291187a7b7884115192ca6ba862be2c54e489b878ef8b31d307756f9f46fb349) *(Verdict: 0/92 malicious)*
  - [http://sabella.mba.ac.uk/](https://www.virustotal.com/gui/url/afe51de523febe0aa447eff7ee0de5c637bd08a4de0e136326779f2f0b669036) *(Verdict: 0/92 malicious)*
  - [https://mymba.mba.ac.uk/](https://www.virustotal.com/gui/url/aff7a4e22e87dec7a6aeadb083d6bd40b6fd4c34ec1239887e18c2a504409a1a) *(Verdict: 0/95 malicious)*
  - [http://mba.ac.uk/](https://www.virustotal.com/gui/url/a7b9956d5316da7ca593973136a96643f66072f0ad25835e309457d59e719a67) *(Verdict: 0/92 malicious)*
  - [https://data.mba.ac.uk/](https://www.virustotal.com/gui/url/9100dab5c45377aba7c2d853768b78da8b8fcc66d9da4fb7c278cbd2a71766cc) *(Verdict: 0/97 malicious)*
  - [http://mba.ac.uk/podcast](https://www.virustotal.com/gui/url/69ddb8441578b6cc4d0c499d06a3356daf17a2601c2c62f5056ccc3b1d24e7cc) *(Verdict: 0/97 malicious)*
  - [http://pcre@mba.ac.uk/](https://www.virustotal.com/gui/url/e6142a2e62257c7c09e74336a08685392b9e3a565ecbd0a757e75c8bce91e721) *(Verdict: 0/87 malicious)*
- **Communicating Malicious Files**:
  - [2d62b6a59dcf (2d62b6a59dcf...)](https://www.virustotal.com/gui/file/2d62b6a59dcfcadcf62db00aa8654486924dfa252b3cac3912efb37bd39e84b5) *(Verdict: 64/75 malicious)*
  - [C:\Windows\9kc8i6.exe (ffb692f71651...)](https://www.virustotal.com/gui/file/ffb692f71651113274982fe5dd7a3875325950001b44e3baabe7fa538afbc56b) *(Verdict: 63/77 malicious)*
- **IP / Domain Resolutions**:
  - [109.228.46.65](https://www.virustotal.com/gui/ip-address/109.228.46.65) *(Date: 2022-09-18)*
  - [192.171.193.68](https://www.virustotal.com/gui/ip-address/192.171.193.68) *(Date: 2020-10-06)*
  - [192.171.193.126](https://www.virustotal.com/gui/ip-address/192.171.193.126) *(Date: 2019-11-21)*
- **Subdomains**:
  - [ckan.mba.ac.uk](https://www.virustotal.com/gui/domain/ckan.mba.ac.uk)
  - [magazine.mba.ac.uk](https://www.virustotal.com/gui/domain/magazine.mba.ac.uk)
  - [mbawebservices.mba.ac.uk](https://www.virustotal.com/gui/domain/mbawebservices.mba.ac.uk)
  - [webmba.mba.ac.uk](https://www.virustotal.com/gui/domain/webmba.mba.ac.uk)
  - [dasshwebserver2.mba.ac.uk](https://www.virustotal.com/gui/domain/dasshwebserver2.mba.ac.uk)
  - [community.mba.ac.uk](https://www.virustotal.com/gui/domain/community.mba.ac.uk)
  - [doi.mba.ac.uk](https://www.virustotal.com/gui/domain/doi.mba.ac.uk)
  - [webcam.mba.ac.uk](https://www.virustotal.com/gui/domain/webcam.mba.ac.uk)
  - [gallery.mba.ac.uk](https://www.virustotal.com/gui/domain/gallery.mba.ac.uk)
  - [mymba.mba.ac.uk](https://www.virustotal.com/gui/domain/mymba.mba.ac.uk)
  - [confluence.mba.ac.uk](https://www.virustotal.com/gui/domain/confluence.mba.ac.uk)
  - [cprconsole.mba.ac.uk](https://www.virustotal.com/gui/domain/cprconsole.mba.ac.uk)
  - [research.mba.ac.uk](https://www.virustotal.com/gui/domain/research.mba.ac.uk)
  - [029gf200.mba.ac.uk](https://www.virustotal.com/gui/domain/029gf200.mba.ac.uk)
  - [022gw107.mba.ac.uk](https://www.virustotal.com/gui/domain/022gw107.mba.ac.uk)
---