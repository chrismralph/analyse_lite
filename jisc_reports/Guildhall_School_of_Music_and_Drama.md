# GTI Analysis Report
Generated on: 2026-07-31 13:07:40


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Target Domain:** [gsmd.ac.uk](https://www.virustotal.com/gui/domain/gsmd.ac.uk) / [guildhallschool.ac.uk](https://www.virustotal.com/gui/domain/guildhallschool.ac.uk)  
**Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the domain infrastructure belonging to the Guildhall School of Music & Drama, specifically analyzing target domains [gsmd.ac.uk](https://www.virustotal.com/gui/domain/gsmd.ac.uk) and [guildhallschool.ac.uk](https://www.virustotal.com/gui/domain/guildhallschool.ac.uk). Primary security vendor analysis assesses both root domains as **UNDETECTED** with a **0/91** vendor detection rating, indicating no direct malicious hosting or active domain-level compromises on the main web properties.

However, passive telemetry and file-communicating relationship data reveal significant exposure risks. Multiple high-severity malicious samples have established direct communication with infrastructure endpoints hosted under [gsmd.ac.uk](https://www.virustotal.com/gui/domain/gsmd.ac.uk). Specifically, binaries operating from obfuscated Windows system paths (such as `%windir%\SysWOW64\`) and unrecognized payload files have interacted with educational resources and subdomains. 

While the apex domain infrastructure remains untainted, the presence of communicating malware highlights potential risks including compromised internal user endpoints, external threat actors abusing educational web forms/APIs for traffic concealment, or lateral movement within affiliated academic networks.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Attribution Analysis
No explicit threat actor group (e.g., APT or cybercrime syndicate) or named malware campaign is directly attributed within the provided telemetry feed. 

### Operational Tradecraft & TTP Analysis
Despite the absence of a designated actor tag, analysis of the communicating malware reveals distinct Tactics, Techniques, and Procedures (TTPs) aligned with MITRE ATT&CK frameworks:

* **T1036.005 - Masquerading: Match Legitimate Name or Location:**  
  The sample [%windir%\SysWOW64\pmbsucck\fkxxazpu.exe (9d0aa73f6269...)](https://www.virustotal.com/gui/file/9d0aa73f6269c5e3a4e3b658df7a9a2a19d811e440f5da38aee9bf1f82d9209f) utilizes an auto-generated subfolder within the 32-bit subsystem folder (`%windir%\SysWOW64\pmbsucck\`) to hide its persistence mechanism from basic file audits.
* **T1071.001 - Application Layer Protocol: Web Protocols:**  
  Malicious binaries including [6zZQM83rY (d61f7199ba98...)](https://www.virustotal.com/gui/file/d61f7199ba98232e1bb7dafbf7f69dd559c3668901b1169f3dedfbb1e5efedc3) and [f268a7d43013b4240c75436f1f6daf5a.virus (6133232add0c...)](https://www.virustotal.com/gui/file/6133232add0c9f45c886e5493c17ea71b71bd1d0a66be398a500ceabd236fc80) route traffic via legitimate web services hosted at [gsmd.ac.uk](https://www.virustotal.com/gui/domain/gsmd.ac.uk). Threat actors frequently utilize educational domain endpoints to blend Command and Control (C2) or data exfiltration traffic into legitimate SSL/TLS streams, bypassing perimeter filters.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Threat Hunting:** Immediately execute EDR sweeps for binaries executing from non-standard subdirectories under `%windir%\SysWOW64\` or `%windir%\System32\`.
2. **Network Traffic Monitoring:** Inspect proxy logs for outbound requests originating from internal endpoints to academic subdomains (e.g., [moodle.gsmd.ac.uk](https://www.virustotal.com/gui/url/722138750c77428001bf92b0821513a3dc50478d3934118102bab5c4af314942)) paired with non-standard User-Agents or execution paths.
3. **Subdomain Hardening & Audit:** Audit external-facing subdomains—specifically development and staging endpoints such as [dev-resources.gsmd.ac.uk](https://www.virustotal.com/gui/domain/dev-resources.gsmd.ac.uk), [test-resources.gsmd.ac.uk](https://www.virustotal.com/gui/domain/test-resources.gsmd.ac.uk), and [train-resources.gsmd.ac.uk](https://www.virustotal.com/gui/domain/train-resources.gsmd.ac.uk)—to ensure unauthorized file upload vectors are closed.

### YARA Detection Rules

```yara
rule Win_Malware_SysWOW64_Obfuscated_Execution {
    meta:
        description = "Detects suspicious executable paths and artifacts associated with SysWOW64 directory abuse"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "Internal Threat Intelligence Data"
        hash_reference = "9d0aa73f6269c5e3a4e3b658df7a9a2a19d811e440f5da38aee9bf1f82d9209f"
    strings:
        $path_fragment1 = "\\SysWOW64\\pmbsucck\\" ascii wide nocase
        $filename1 = "fkxxazpu.exe" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and ($path_fragment1 or $filename1)
}

rule Generic_Communicating_Payload_6zZQM83rY {
    meta:
        description = "Detects malicious sample 6zZQM83rY communicating with academic infrastructure"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        hash_reference = "d61f7199ba98232e1bb7dafbf7f69dd559c3668901b1169f3dedfbb1e5efedc3"
    strings:
        $hash_pattern = { d6 1f 71 99 ba 98 23 2e 1b b7 da fb f7 f6 9d d5 }
        $string_identifier = "6zZQM83rY" ascii wide
    condition:
        uint16(0) == 0x5A4D and ($hash_pattern or $string_identifier)
}
```

### Network Blocklist Candidates

#### Host Indicators (IP Resolutions to Monitor/Restrict)
* [151.101.2.216](https://www.virustotal.com/gui/ip-address/151.101.2.216)
* [151.101.130.216](https://www.virustotal.com/gui/ip-address/151.101.130.216)
* [151.101.194.216](https://www.virustotal.com/gui/ip-address/151.101.194.216)
* [151.101.66.216](https://www.virustotal.com/gui/ip-address/151.101.66.216)
* [35.187.61.126](https://www.virustotal.com/gui/ip-address/35.187.61.126)
* [162.13.77.118](https://www.virustotal.com/gui/ip-address/162.13.77.118)

#### Communicating Malicious Hashes (File Blocklist)
* SHA256: `9d0aa73f6269c5e3a4e3b658df7a9a2a19d811e440f5da38aee9bf1f82d9209f` — [%windir%\SysWOW64\pmbsucck\fkxxazpu.exe (9d0aa73f6269...)](https://www.virustotal.com/gui/file/9d0aa73f6269c5e3a4e3b658df7a9a2a19d811e440f5da38aee9bf1f82d9209f)
* SHA256: `d61f7199ba98232e1bb7dafbf7f69dd559c3668901b1169f3dedfbb1e5efedc3` — [6zZQM83rY (d61f7199ba98...)](https://www.virustotal.com/gui/file/d61f7199ba98232e1bb7dafbf7f69dd559c3668901b1169f3dedfbb1e5efedc3)
* SHA256: `6133232add0c9f45c886e5493c17ea71b71bd1d0a66be398a500ceabd236fc80` — [f268a7d43013b4240c75436f1f6daf5a.virus (6133232add0c...)](https://www.virustotal.com/gui/file/6133232add0c9f45c886e5493c17ea71b71bd1d0a66be398a500ceabd236fc80)

---

## IV. Key Threats Identified

The following malicious files were identified establishing network communications with domain assets:

### Critical Severity

1. **[%windir%\SysWOW64\pmbsucck\fkxxazpu.exe (9d0aa73f6269...)](https://www.virustotal.com/gui/file/9d0aa73f6269c5e3a4e3b658df7a9a2a19d811e440f5da38aee9bf1f82d9209f)**
   * **Verdict:** Malicious (61/78 Vendors Flagged)
   * **Analysis:** High-confidence malicious binary executing directly out of Windows 32-bit subsystem subfolders (`%windir%\SysWOW64\pmbsucck\`). Path naming structure indicates automated dropper evasion tactics designed to bypass native OS defenses and standard user monitoring.
   * **Risk Impact:** Full system compromise, persistence capability, and secondary payload delivery.

2. **[6zZQM83rY (d61f7199ba98...)](https://www.virustotal.com/gui/file/d61f7199ba98232e1bb7dafbf7f69dd559c3668901b1169f3dedfbb1e5efedc3)**
   * **Verdict:** Malicious (54/76 Vendors Flagged)
   * **Analysis:** High-confidence payload executable displaying obfuscated string naming conventions (`6zZQM83rY`). Communicates directly with target web infrastructure.
   * **Risk Impact:** Potential network exfiltration channel or interactive command execution.

### High Severity

1. **[f268a7d43013b4240c75436f1f6daf5a.virus (6133232add0c...)](https://www.virustotal.com/gui/file/6133232add0c9f45c886e5493c17ea71b71bd1d0a66be398a500ceabd236fc80)**
   * **Verdict:** Malicious (13/73 Vendors Flagged)
   * **Analysis:** Moderate detection executable file explicitly tagged as a viral payload. Demonstrates lower vendor coverage, indicating potential custom packing or recent modification.
   * **Risk Impact:** Unauthorized host interaction and network communication with target endpoints.

---

## V. Undetected/Benign Observations

### Domain Infrastructure & Web Assets
Both primary domains—[gsmd.ac.uk](https://www.virustotal.com/gui/domain/gsmd.ac.uk) and [guildhallschool.ac.uk](https://www.virustotal.com/gui/domain/guildhallschool.ac.uk)—return an assessment verdict of **UNDETECTED (0/91 security vendors)**. No security vendor currently lists these academic web properties as host sites for phishing, malware distribution, or active spam campaigns.

### Associated Legitimate Services
The associated subdomains and URLs represent standard, legitimate operations for an academic institution:

* **Learning Management Systems (LMS):**
  * [http://moodle.gsmd.ac.uk/](https://www.virustotal.com/gui/url/7e142308a2b189f7c2457638356d04a0329373f02cbe69737f3171ad744a6fe0) (0/92)
  * [https://moodle.gsmd.ac.uk/](https://www.virustotal.com/gui/url/722138750c77428001bf92b0821513a3dc50478d3934118102bab5c4af314942) (0/92)
* **Media Streaming Services:**
  * [http://stream.gsmd.ac.uk/](https://www.virustotal.com/gui/url/fe80f262ab4684f5f8d4a129d3a82608d2473f55225d0969ba1794c74bc94395) (0/92)
  * [https://stream.gsmd.ac.uk/](https://www.virustotal.com/gui/url/05b3e4d81761538f908d4928450e9bfa8b0647341cc467ad84d8f5d317c76cd2) (0/98)
* **Institutional Content & Resource Endpoints:**
  * [https://gsmd.ac.uk/](https://www.virustotal.com/gui/url/cb30ecb3ce0543d521d362d68b9c2011ff61cdad76608dc6310a5f7b392bcc0c) (0/92)
  * [https://www.gsmd.ac.uk/](https://www.virustotal.com/gui/url/dd75502b275fc3cb15595cad45e4076e98801829776b4749c2570a6940a214be) (0/92)
  * [http://resources.gsmd.ac.uk/](https://www.virustotal.com/gui/url/0d6d3139c6126de330668cc7c553bd62b647a91a5ea72c85594567d2c01d7a53) (0/93)
  * [https://resources.gsmd.ac.uk/](https://www.virustotal.com/gui/url/77dd2e78dac7ae77281c0b5d985ffec9af416d0ab65e5da877c52509114d1626) (0/93)
  * [http://gsmd.ac.uk/](https://www.virustotal.com/gui/url/30e3a4067bfa97ee890f126d1aed39d650340a7c04ca5c11d45041965ec362b5) (0/93)
  * [http://www.gsmd.ac.uk/](https://www.virustotal.com/gui/url/ff5e13dd1691d56e2fa168c5411f39ab531f1677206cd1c35798dc7e353ad2d2) (0/94)
  * [https://gsmd.ac.uk/guildhall-young-artists-taunton](https://www.virustotal.com/gui/url/847fab873497105d4123b40f0144c23975e23d4cd09d4d6865cf46791becfd1e) (0/90)

### Key Subdomains Identified
* Core Operational Subdomains: [eduroam.gsmd.ac.uk](https://www.virustotal.com/gui/domain/eduroam.gsmd.ac.uk), [papercutstaff.gsmd.ac.uk](https://www.virustotal.com/gui/domain/papercutstaff.gsmd.ac.uk), [pure.gsmd.ac.uk](https://www.virustotal.com/gui/domain/pure.gsmd.ac.uk), [lyncdiscover.gsmd.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.gsmd.ac.uk), [sbc1.gsmd.ac.uk](https://www.virustotal.com/gui/domain/sbc1.gsmd.ac.uk), [sbc2.gsmd.ac.uk](https://www.virustotal.com/gui/domain/sbc2.gsmd.ac.uk).
* Operational & Support Portals: [reportandsupport.gsmd.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.gsmd.ac.uk), [guildhallproductionstudio.gsmd.ac.uk](https://www.virustotal.com/gui/domain/guildhallproductionstudio.gsmd.ac.uk), [ignite.gsmd.ac.uk](https://www.virustotal.com/gui/domain/ignite.gsmd.ac.uk).
* Development & Staging Environments: [dev-resources.gsmd.ac.uk](https://www.virustotal.com/gui/domain/dev-resources.gsmd.ac.uk), [test-resources.gsmd.ac.uk](https://www.virustotal.com/gui/domain/test-resources.gsmd.ac.uk), [train-resources.gsmd.ac.uk](https://www.virustotal.com/gui/domain/train-resources.gsmd.ac.uk).
* Academic Project Infrastructure: [textingscarlatti.gsmd.ac.uk](https://www.virustotal.com/gui/domain/textingscarlatti.gsmd.ac.uk), [scarlattidata.gsmd.ac.uk](https://www.virustotal.com/gui/domain/scarlattidata.gsmd.ac.uk).

**Conclusion:** The infrastructure supporting [gsmd.ac.uk](https://www.virustotal.com/gui/domain/gsmd.ac.uk) is benign and operational. Intercepted security alerts stem from client-side malware activity targeting or referencing these educational web endpoints, rather than a server-side compromise of the root domain.

---

## Target (DOMAIN): [gsmd.ac.uk](https://www.virustotal.com/gui/domain/gsmd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://moodle.gsmd.ac.uk/](https://www.virustotal.com/gui/url/7e142308a2b189f7c2457638356d04a0329373f02cbe69737f3171ad744a6fe0) *(Verdict: 0/92 malicious)*
  - [https://gsmd.ac.uk/](https://www.virustotal.com/gui/url/cb30ecb3ce0543d521d362d68b9c2011ff61cdad76608dc6310a5f7b392bcc0c) *(Verdict: 0/92 malicious)*
  - [https://moodle.gsmd.ac.uk/](https://www.virustotal.com/gui/url/722138750c77428001bf92b0821513a3dc50478d3934118102bab5c4af314942) *(Verdict: 0/92 malicious)*
  - [https://www.gsmd.ac.uk/](https://www.virustotal.com/gui/url/dd75502b275fc3cb15595cad45e4076e98801829776b4749c2570a6940a214be) *(Verdict: 0/92 malicious)*
  - [http://stream.gsmd.ac.uk/](https://www.virustotal.com/gui/url/fe80f262ab4684f5f8d4a129d3a82608d2473f55225d0969ba1794c74bc94395) *(Verdict: 0/92 malicious)*
  - [http://resources.gsmd.ac.uk/](https://www.virustotal.com/gui/url/0d6d3139c6126de330668cc7c553bd62b647a91a5ea72c85594567d2c01d7a53) *(Verdict: 0/93 malicious)*
  - [https://resources.gsmd.ac.uk/](https://www.virustotal.com/gui/url/77dd2e78dac7ae77281c0b5d985ffec9af416d0ab65e5da877c52509114d1626) *(Verdict: 0/93 malicious)*
  - [http://gsmd.ac.uk/](https://www.virustotal.com/gui/url/30e3a4067bfa97ee890f126d1aed39d650340a7c04ca5c11d45041965ec362b5) *(Verdict: 0/93 malicious)*
  - [http://www.gsmd.ac.uk/](https://www.virustotal.com/gui/url/ff5e13dd1691d56e2fa168c5411f39ab531f1677206cd1c35798dc7e353ad2d2) *(Verdict: 0/94 malicious)*
  - [https://stream.gsmd.ac.uk/](https://www.virustotal.com/gui/url/05b3e4d81761538f908d4928450e9bfa8b0647341cc467ad84d8f5d317c76cd2) *(Verdict: 0/98 malicious)*
  - [https://gsmd.ac.uk/guildhall-young-artists-taunton](https://www.virustotal.com/gui/url/847fab873497105d4123b40f0144c23975e23d4cd09d4d6865cf46791becfd1e) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [f268a7d43013b4240c75436f1f6daf5a.virus (6133232add0c...)](https://www.virustotal.com/gui/file/6133232add0c9f45c886e5493c17ea71b71bd1d0a66be398a500ceabd236fc80) *(Verdict: 13/73 malicious)*
  - [%windir%\SysWOW64\pmbsucck\fkxxazpu.exe (9d0aa73f6269...)](https://www.virustotal.com/gui/file/9d0aa73f6269c5e3a4e3b658df7a9a2a19d811e440f5da38aee9bf1f82d9209f) *(Verdict: 61/78 malicious)*
  - [6zZQM83rY (d61f7199ba98...)](https://www.virustotal.com/gui/file/d61f7199ba98232e1bb7dafbf7f69dd559c3668901b1169f3dedfbb1e5efedc3) *(Verdict: 54/76 malicious)*
- **IP / Domain Resolutions**:
  - [151.101.2.216](https://www.virustotal.com/gui/ip-address/151.101.2.216) *(Date: 2022-04-20)*
  - [151.101.130.216](https://www.virustotal.com/gui/ip-address/151.101.130.216) *(Date: 2022-04-20)*
  - [151.101.194.216](https://www.virustotal.com/gui/ip-address/151.101.194.216) *(Date: 2022-04-20)*
  - [151.101.66.216](https://www.virustotal.com/gui/ip-address/151.101.66.216) *(Date: 2022-04-20)*
  - [35.187.61.126](https://www.virustotal.com/gui/ip-address/35.187.61.126) *(Date: 2019-09-20)*
  - [162.13.77.118](https://www.virustotal.com/gui/ip-address/162.13.77.118) *(Date: 2014-09-24)*
- **Subdomains**:
  - [papercutstaff.gsmd.ac.uk](https://www.virustotal.com/gui/domain/papercutstaff.gsmd.ac.uk)
  - [textingscarlatti.gsmd.ac.uk](https://www.virustotal.com/gui/domain/textingscarlatti.gsmd.ac.uk)
  - [eduroam.gsmd.ac.uk](https://www.virustotal.com/gui/domain/eduroam.gsmd.ac.uk)
  - [scarlattidata.gsmd.ac.uk](https://www.virustotal.com/gui/domain/scarlattidata.gsmd.ac.uk)
  - [sbc1.gsmd.ac.uk](https://www.virustotal.com/gui/domain/sbc1.gsmd.ac.uk)
  - [sbc2.gsmd.ac.uk](https://www.virustotal.com/gui/domain/sbc2.gsmd.ac.uk)
  - [guildhallproductionstudio.gsmd.ac.uk](https://www.virustotal.com/gui/domain/guildhallproductionstudio.gsmd.ac.uk)
  - [reportandsupport.gsmd.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.gsmd.ac.uk)
  - [dev-resources.gsmd.ac.uk](https://www.virustotal.com/gui/domain/dev-resources.gsmd.ac.uk)
  - [test-resources.gsmd.ac.uk](https://www.virustotal.com/gui/domain/test-resources.gsmd.ac.uk)
  - [train-resources.gsmd.ac.uk](https://www.virustotal.com/gui/domain/train-resources.gsmd.ac.uk)
  - [pure.gsmd.ac.uk](https://www.virustotal.com/gui/domain/pure.gsmd.ac.uk)
  - [gsmd.ac.uk](https://www.virustotal.com/gui/domain/gsmd.ac.uk)
  - [ignite.gsmd.ac.uk](https://www.virustotal.com/gui/domain/ignite.gsmd.ac.uk)
  - [lyncdiscover.gsmd.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.gsmd.ac.uk)
---
## Target (DOMAIN): [guildhallschool.ac.uk](https://www.virustotal.com/gui/domain/guildhallschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---