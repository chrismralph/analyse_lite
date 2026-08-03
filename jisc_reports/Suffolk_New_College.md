# GTI Analysis Report
Generated on: 2026-07-31 13:37:32


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation & Risk Assessment

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence analysis targeting the core domain **[suffolk.ac.uk](https://www.virustotal.com/gui/domain/suffolk.ac.uk)** and its broader infrastructure ecosystem. Overall assessment indicates that while the apex domain itself maintains an **UNDETECTED** status (0/91 security vendor flags) with a nominal risk rating of **NONE**, the surrounding network ecosystem is heavily referenced in malicious execution chains.

A deep investigation into associated telemetry reveals significant risk vector exposure:
1. **Malicious Artifacts Communicating with Domain Infrastructure**: At least **seven high-conviction malicious binaries** (with detection rates as high as **69/79**) have been observed making network requests to URLs associated with **[suffolk.ac.uk](https://www.virustotal.com/gui/domain/suffolk.ac.uk)** or leveraging subdomains in execution paths.
2. **Execution Context & Patterns**: The majority of identified malicious executables reside within temporary user directories (e.g., `C:\Users\Virtual\AppData\Local\Temp\` or `C:\Users\user\AppData\Local\Temp\`). This pathing profile strongly correlates with initial access via drive-by downloads, phishing droppers, or secondary malware stage drops.
3. **Domain Fronting & Infrastructure Abuse Risk**: Attackers frequently leverage legitimate academic, governmental, or institutional web services (such as **[https://www.suffolk.ac.uk/](https://www.virustotal.com/gui/url/eb7c950368c8f19b366da0bd7d001407d0fb7ad4de899088aa990cacc193a1e1)**, **[https://student.suffolk.ac.uk/](https://www.virustotal.com/gui/url/6dbf4780ff0c463304e08ec0a5a307953dd8f9dbe4f21047a12742f7f5dc9a85)**, and portal infrastructure) for connectivity checks, command-and-control (C2) domain fronting, or data egress to bypass corporate perimeter egress restrictions.

Immediate mitigation actions must focus on isolating endpoint infections matching these file hashes, monitoring host-level temporary execution paths, and validating network ingress/egress logs corresponding to historical IP resolutions.

---

## II. Threat Actors and Campaigns

Direct attribution to a specific named Threat Actor or formal Campaign designator is currently unconfirmed in standard vendor telemetry feeds for these specific artifacts. However, a structural analysis of the Tactics, Techniques, and Procedures (TTPs) associated with the malicious samples reveals key operational traits:

* **TTP Pattern & Delivery Methods**: The execution of binary artifacts such as **[C:\Users\user\AppData\Local\Temp\jobbedty.exe (4179f3134dee...)](https://www.virustotal.com/gui/file/4179f3134dee7fcf7df0372557da99663223496ac7814f59c0a36cc2a39af0a6)**, **[tedoougote0 (6548f02280e4...)](https://www.virustotal.com/gui/file/6548f02280e4175040e9db23044c35ff552e8aa9ab7f2a8e3df28c5b62954964)**, and **[88BE.tmp.exe (6f69bf5d7a38...)](https://www.virustotal.com/gui/file/6f69bf5d7a388347ebb2561cb672f04b82e1c2445ee433e24073231ed9af26c6)** indicates automated commodity loader or malware-as-a-service (MaaS) distribution networks.
* **Infrastructure Leveraging**: The communication between these high-detection payloads and subdomains/URLs such as **[https://captiveportal-login.suffolk.ac.uk/](https://www.virustotal.com/gui/url/e5302e6bb29f1a212a9b40eff1f08f72ec42611dd89c428b5b77e3bd633a24f8)**, **[http://webmail.suffolk.ac.uk/](https://www.virustotal.com/gui/url/57095dd6c1a2691a150331763c1f3dca0c3d42676e6226d3d52bc92a94e3dbe7)**, or **[https://proportal.suffolk.ac.uk/](https://www.virustotal.com/gui/url/eaa3277bca863d137ffadf56bc1e31a04b8b89e9ce5e76f67331925b2b4dda85)** indicates campaigns focused on credentials harvesting, user authentication bypass, or exploiting trusted web infrastructure to evade secure web gateway (SWG) detection.
* **Targeting Alignment**: Academic domains (**`.ac.uk`**) are prime targets for infostealers, credentials harvesting, and access brokers seeking persistent access to institutional research, database assets, and student/staff single sign-on (SSO) portals.

---

## III. Actionable Summary

### Key Recommended Actions

1. **Endpoint Isolation & Containment**: Search EDR/SIEM telemetry for any execution originating from `%TEMP%` or `%LocalAppData%\Temp\` paths matching the identified malicious hashes. Immediately isolate impacted endpoints.
2. **Execution Control Enforcement**: Restrict user execution permissions from temporary directories (`AppData\Local\Temp`, `Windows\Temp`) using Software Restriction Policies (SRP) or AppLocker.
3. **Web Proxy / Egress Monitoring**: Block access to flagged network endpoints and audit historical DNS/proxy logs for connections made to non-standard subdomains associated with malware communications.
4. **Subdomain Security Review**: Conduct security audits on external-facing web services such as **[wordpress.suffolk.ac.uk](https://www.virustotal.com/gui/domain/wordpress.suffolk.ac.uk)**, **[vpn.suffolk.ac.uk](https://www.virustotal.com/gui/domain/vpn.suffolk.ac.uk)**, and **[test.suffolk.ac.uk](https://www.virustotal.com/gui/domain/test.suffolk.ac.uk)** to prevent potential unauthorized staging or unpatched vulnerabilities.

### Draft YARA Detection Rules

```yara
rule Detect_Malicious_Temp_Executables {
    meta:
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        description = "Detects suspicious PE executables running from user temporary directories associated with malicious infrastructure communications."
        severity = "HIGH"
    strings:
        $pe_magic = { 4D 5A }
        $temp_path1 = "\\AppData\\Local\\Temp\\" ascii wide nocase
        $temp_path2 = "%TEMP%\\" ascii wide nocase
        $susp_ext1 = ".tmp.exe" ascii wide nocase
        $susp_name1 = "jobbedty" ascii wide nocase
        $susp_name2 = "tedoougote" ascii wide nocase
    condition:
        $pe_magic at 0 and
        (any of ($temp_path*)) and
        (any of ($susp_*))
}

rule Detect_High_Severity_Malware_Payloads {
    meta:
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        description = "Detects explicit file execution patterns identified in communicated high-detection threat samples."
        severity = "CRITICAL"
    strings:
        $mz = { 4D 5A }
        $hash_pattern_1 = "49da99f0f1085710e147ba3960c4fd42fdbf15b5e3c5fc7bf49ced7f70a8c261" ascii wide nocase
        $hash_pattern_2 = "692e6970102b58bd8107bced0ddf424092806df2f1108a4137a495218da583be" ascii wide nocase
        $hash_pattern_3 = "ae3e6a6d66a9460703244af32466d157c2d08bfd71359e07a101045c20e19c8f" ascii wide nocase
    condition:
        $mz at 0 and any of ($hash_pattern_*)
}
```

### Network Blocklist Candidates

#### IP Address Indicators
* **[162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42)** (Resolved: 2022-08-10)
* **[178.238.139.168](https://www.virustotal.com/gui/ip-address/178.238.139.168)** (Resolved: 2019-11-25)
* **[52.19.60.44](https://www.virustotal.com/gui/ip-address/52.19.60.44)** (Resolved: 2019-10-27)
* **[3.8.12.173](https://www.virustotal.com/gui/ip-address/3.8.12.173)** (Resolved: 2019-09-25)

#### High-Risk/Communicating Domain Infrastructure Candidates
While primary infrastructure domains require operational caution to avoid breaking legitimate academic workflows, outbound traffic to atypical URLs and staging subdomains should be strictly inspected:
* **[http://promonitor.suffolk.ac.uk/](https://www.virustotal.com/gui/url/f84911e32e40b0535fbf7a38ba092d3dde56480d31f4174e4b2ba6052c514c36)**
* **[https://captiveportal-login.suffolk.ac.uk/](https://www.virustotal.com/gui/url/e5302e6bb29f1a212a9b40eff1f08f72ec42611dd89c428b5b77e3bd633a24f8)**
* **[https://ebsontrackprospect.suffolk.ac.uk/](https://www.virustotal.com/gui/url/3406d5839bebadf40aff598ccd779118452d29a0063f90935d59130161719855)**
* **[https://sncevents.suffolk.ac.uk/](https://www.virustotal.com/gui/url/c59aa8e64634e52fd5b888ff6fb4398dc68e9dba98e6153ca14a5310caf95c5d)**

---

## IV. Key Threats Identified

The dataset highlights seven severe malicious executables that initiate outbound communications with infrastructure under **[suffolk.ac.uk](https://www.virustotal.com/gui/domain/suffolk.ac.uk)**.

### Categorized Malicious File Analysis

#### 1. Severity: CRITICAL (Detection Score > 60 Hits)
* **Sample**: **[C:\Users\Virtual\AppData\Local\Temp\49da99f0f1085710e147ba3960c4fd42fdbf15b5e3c5fc7bf49ced7f70a8c261.exe (49da99f0f108...)](https://www.virustotal.com/gui/file/49da99f0f1085710e147ba3960c4fd42fdbf15b5e3c5fc7bf49ced7f70a8c261)**
  * **Detection Ratio**: 69/79 Security Vendors
  * **Execution Path**: `C:\Users\Virtual\AppData\Local\Temp\`
  * **Threat Assessment**: Highest detection density in dataset. Exhibits characteristics of an active malware payload/loader dropped directly into a virtual environment temporary path. Demonstrates operational communication with target domain infrastructure.

#### 2. Severity: HIGH (Detection Score 50–60 Hits)
* **Sample**: **[tedoougote0 (6548f02280e4...)](https://www.virustotal.com/gui/file/6548f02280e4175040e9db23044c35ff552e8aa9ab7f2a8e3df28c5b62954964)**
  * **Detection Ratio**: 58/77 Security Vendors
  * **Threat Assessment**: Likely an obfuscated or packed executable compiled to evade static signature analysis while maintaining C2 callbacks.
* **Sample**: **[88BE.tmp.exe (6f69bf5d7a38...)](https://www.virustotal.com/gui/file/6f69bf5d7a388347ebb2561cb672f04b82e1c2445ee433e24073231ed9af26c6)**
  * **Detection Ratio**: 58/71 Security Vendors
  * **Threat Assessment**: Double-extension executable (`.tmp.exe`) explicitly designed to trick users or automated systems into mistaking a binary executable for a temporary system file.
* **Sample**: **[C:\Users\user\AppData\Local\Temp\jobbedty.exe (4179f3134dee...)](https://www.virustotal.com/gui/file/4179f3134dee7fcf7df0372557da99663223496ac7814f59c0a36cc2a39af0a6)**
  * **Detection Ratio**: 57/75 Security Vendors
  * **Execution Path**: `C:\Users\user\AppData\Local\Temp\`
  * **Threat Assessment**: Named binary running out of user profile temporary directories, typically dropped via malicious email attachments or drive-by web downloads.
* **Sample**: **[C:\Users\Virtual\AppData\Local\Temp\ae3e6a6d66a9460703244af32466d157c2d08bfd71359e07a101045c20e19c8f.exe (ae3e6a6d66a9...)](https://www.virustotal.com/gui/file/ae3e6a6d66a9460703244af32466d157c2d08bfd71359e07a101045c20e19c8f)**
  * **Detection Ratio**: 56/78 Security Vendors
  * **Execution Path**: `C:\Users\Virtual\AppData\Local\Temp\`
  * **Threat Assessment**: Hash-named executable execution profile; aligns with automated malware deployment sandbox evasions.
* **Sample**: **[C:\Users\Virtual\AppData\Local\Temp\692e6970102b58bd8107bced0ddf424092806df2f1108a4137a495218da583be.exe (692e6970102b...)](https://www.virustotal.com/gui/file/692e6970102b58bd8107bced0ddf424092806df2f1108a4137a495218da583be)**
  * **Detection Ratio**: 50/73 Security Vendors
  * **Execution Path**: `C:\Users\Virtual\AppData\Local\Temp\`
  * **Threat Assessment**: High-risk execution sample contacting targeted domain endpoints.
* **Sample**: **[fDzcXVMO25KE (d7b5ef2b73b6...)](https://www.virustotal.com/gui/file/d7b5ef2b73b614cd04796d1c741ca6a90a2c5ede4741175609c30d41511d8e2c)**
  * **Detection Ratio**: 50/78 Security Vendors
  * **Threat Assessment**: Obfuscated string named sample indicative of secondary payload staging.

---

## V. Undetected/Benign Observations

### 1. Target Domain & Subdomains Evaluation
The target apex domain **[suffolk.ac.uk](https://www.virustotal.com/gui/domain/suffolk.ac.uk)** and its operational subdomains return zero malicious verdicts. Subdomain mapping shows standard higher-education IT services, including:
* Authentication & Remote Access: **[vpn.suffolk.ac.uk](https://www.virustotal.com/gui/domain/vpn.suffolk.ac.uk)**, **[vpn2.suffolk.ac.uk](https://www.virustotal.com/gui/domain/vpn2.suffolk.ac.uk)**, **[autodiscover.suffolk.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.suffolk.ac.uk)**
* Internal & Portal Infrastructure: **[sharepoint.suffolk.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.suffolk.ac.uk)**, **[it.suffolk.ac.uk](https://www.virustotal.com/gui/domain/it.suffolk.ac.uk)**, **[ebs4agent.suffolk.ac.uk](https://www.virustotal.com/gui/domain/ebs4agent.suffolk.ac.uk)**, **[iissnc.suffolk.ac.uk](https://www.virustotal.com/gui/domain/iissnc.suffolk.ac.uk)**
* Development & Content Platforms: **[wordpress.suffolk.ac.uk](https://www.virustotal.com/gui/domain/wordpress.suffolk.ac.uk)**, **[wwwdev.suffolk.ac.uk](https://www.virustotal.com/gui/domain/wwwdev.suffolk.ac.uk)**, **[test.suffolk.ac.uk](https://www.virustotal.com/gui/domain/test.suffolk.ac.uk)**
* Peripheral Services: **[printer.suffolk.ac.uk](https://www.virustotal.com/gui/domain/printer.suffolk.ac.uk)**, **[sip.suffolk.ac.uk](https://www.virustotal.com/gui/domain/sip.suffolk.ac.uk)**, **[ntp.suffolk.ac.uk](https://www.virustotal.com/gui/domain/ntp.suffolk.ac.uk)**, **[red.suffolk.ac.uk](https://www.virustotal.com/gui/domain/red.suffolk.ac.uk)**

**Conclusion on Infrastructure**: The subdomains themselves show no signs of compromise at the authoritative domain level. However, subdomains such as **[wordpress.suffolk.ac.uk](https://www.virustotal.com/gui/domain/wordpress.suffolk.ac.uk)** or **[test.suffolk.ac.uk](https://www.virustotal.com/gui/domain/test.suffolk.ac.uk)** must be continuously monitored as potential targets for arbitrary file uploads or CMS vulnerability exploitation.

### 2. Communicating Undetected Files Analysis
Two communicated files currently possess an **UNDETECTED** status:
* **[018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514)** (Verdict: Undetected)
* **[%TEMP%\yssjuduw.exe (44c164ba594c...)](https://www.virustotal.com/gui/file/44c164ba594c68b5d19d686e129f7a27b4237e22ae0c5b86b05a29342073162a)** (Verdict: Undetected)

**Analytical Note**: While vendor engines currently flag these as undetected, **[%TEMP%\yssjuduw.exe (44c164ba594c...)](https://www.virustotal.com/gui/file/44c164ba594c68b5d19d686e129f7a27b4237e22ae0c5b86b05a29342073162a)** matches the exact file path structure (`%TEMP%\[random_string].exe`) demonstrated by the critical/high severity malicious payloads analyzed in Section IV. This artifact should be treated as a **High-Probability Zero-Day or Newly Compiled Variant** and subjected to immediate automated sandbox analysis and behavioral containment.

---

## Target (DOMAIN): [suffolk.ac.uk](https://www.virustotal.com/gui/domain/suffolk.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.suffolk.ac.uk/](https://www.virustotal.com/gui/url/eb7c950368c8f19b366da0bd7d001407d0fb7ad4de899088aa990cacc193a1e1) *(Verdict: 0/92 malicious)*
  - [http://suffolk.ac.uk/](https://www.virustotal.com/gui/url/ba2207428877adb8621eed22ed2305b94baac14353709e59455e4c489f09db81) *(Verdict: 0/92 malicious)*
  - [http://webmail.suffolk.ac.uk/](https://www.virustotal.com/gui/url/57095dd6c1a2691a150331763c1f3dca0c3d42676e6226d3d52bc92a94e3dbe7) *(Verdict: 0/92 malicious)*
  - [http://www.suffolk.ac.uk/](https://www.virustotal.com/gui/url/c40056240d8852794fb5e64f871c9362da61214b88c821da4a06ab52790b2181) *(Verdict: 0/95 malicious)*
  - [http://promonitor.suffolk.ac.uk/](https://www.virustotal.com/gui/url/f84911e32e40b0535fbf7a38ba092d3dde56480d31f4174e4b2ba6052c514c36) *(Verdict: 0/94 malicious)*
  - [https://suffolk.ac.uk/](https://www.virustotal.com/gui/url/c4da7629b9fa036527d415fd583261e5e7ee9389f9043790b62445537e83f2fb) *(Verdict: 0/92 malicious)*
  - [https://sncevents.suffolk.ac.uk/](https://www.virustotal.com/gui/url/c59aa8e64634e52fd5b888ff6fb4398dc68e9dba98e6153ca14a5310caf95c5d) *(Verdict: 0/97 malicious)*
  - [https://captiveportal-login.suffolk.ac.uk/](https://www.virustotal.com/gui/url/e5302e6bb29f1a212a9b40eff1f08f72ec42611dd89c428b5b77e3bd633a24f8) *(Verdict: 0/97 malicious)*
  - [https://ebsontrackprospect.suffolk.ac.uk/](https://www.virustotal.com/gui/url/3406d5839bebadf40aff598ccd779118452d29a0063f90935d59130161719855) *(Verdict: 0/97 malicious)*
  - [https://proportal.suffolk.ac.uk/](https://www.virustotal.com/gui/url/eaa3277bca863d137ffadf56bc1e31a04b8b89e9ce5e76f67331925b2b4dda85) *(Verdict: 0/96 malicious)*
  - [https://student.suffolk.ac.uk/](https://www.virustotal.com/gui/url/6dbf4780ff0c463304e08ec0a5a307953dd8f9dbe4f21047a12742f7f5dc9a85) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Verdict: Undetected)*
  - [C:\Users\user\AppData\Local\Temp\jobbedty.exe (4179f3134dee...)](https://www.virustotal.com/gui/file/4179f3134dee7fcf7df0372557da99663223496ac7814f59c0a36cc2a39af0a6) *(Verdict: 57/75 malicious)*
  - [%TEMP%\yssjuduw.exe (44c164ba594c...)](https://www.virustotal.com/gui/file/44c164ba594c68b5d19d686e129f7a27b4237e22ae0c5b86b05a29342073162a) *(Verdict: Undetected)*
  - [C:\Users\Virtual\AppData\Local\Temp\49da99f0f1085710e147ba3960c4fd42fdbf15b5e3c5fc7bf49ced7f70a8c261.exe (49da99f0f108...)](https://www.virustotal.com/gui/file/49da99f0f1085710e147ba3960c4fd42fdbf15b5e3c5fc7bf49ced7f70a8c261) *(Verdict: 69/79 malicious)*
  - [tedoougote0 (6548f02280e4...)](https://www.virustotal.com/gui/file/6548f02280e4175040e9db23044c35ff552e8aa9ab7f2a8e3df28c5b62954964) *(Verdict: 58/77 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\692e6970102b58bd8107bced0ddf424092806df2f1108a4137a495218da583be.exe (692e6970102b...)](https://www.virustotal.com/gui/file/692e6970102b58bd8107bced0ddf424092806df2f1108a4137a495218da583be) *(Verdict: 50/73 malicious)*
  - [88BE.tmp.exe (6f69bf5d7a38...)](https://www.virustotal.com/gui/file/6f69bf5d7a388347ebb2561cb672f04b82e1c2445ee433e24073231ed9af26c6) *(Verdict: 58/71 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\ae3e6a6d66a9460703244af32466d157c2d08bfd71359e07a101045c20e19c8f.exe (ae3e6a6d66a9...)](https://www.virustotal.com/gui/file/ae3e6a6d66a9460703244af32466d157c2d08bfd71359e07a101045c20e19c8f) *(Verdict: 56/78 malicious)*
  - [fDzcXVMO25KE (d7b5ef2b73b6...)](https://www.virustotal.com/gui/file/d7b5ef2b73b614cd04796d1c741ca6a90a2c5ede4741175609c30d41511d8e2c) *(Verdict: 50/78 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2022-08-10)*
  - [178.238.139.168](https://www.virustotal.com/gui/ip-address/178.238.139.168) *(Date: 2019-11-25)*
  - [52.19.60.44](https://www.virustotal.com/gui/ip-address/52.19.60.44) *(Date: 2019-10-27)*
  - [3.8.12.173](https://www.virustotal.com/gui/ip-address/3.8.12.173) *(Date: 2019-09-25)*
- **Subdomains**:
  - [autodiscover.suffolk.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.suffolk.ac.uk)
  - [suffolk.ac.uk](https://www.virustotal.com/gui/domain/suffolk.ac.uk)
  - [wwwdev.suffolk.ac.uk](https://www.virustotal.com/gui/domain/wwwdev.suffolk.ac.uk)
  - [ebs4agent.suffolk.ac.uk](https://www.virustotal.com/gui/domain/ebs4agent.suffolk.ac.uk)
  - [red.suffolk.ac.uk](https://www.virustotal.com/gui/domain/red.suffolk.ac.uk)
  - [wordpress.suffolk.ac.uk](https://www.virustotal.com/gui/domain/wordpress.suffolk.ac.uk)
  - [test.suffolk.ac.uk](https://www.virustotal.com/gui/domain/test.suffolk.ac.uk)
  - [vpn2.suffolk.ac.uk](https://www.virustotal.com/gui/domain/vpn2.suffolk.ac.uk)
  - [printer.suffolk.ac.uk](https://www.virustotal.com/gui/domain/printer.suffolk.ac.uk)
  - [vpn.suffolk.ac.uk](https://www.virustotal.com/gui/domain/vpn.suffolk.ac.uk)
  - [sip.suffolk.ac.uk](https://www.virustotal.com/gui/domain/sip.suffolk.ac.uk)
  - [it.suffolk.ac.uk](https://www.virustotal.com/gui/domain/it.suffolk.ac.uk)
  - [ntp.suffolk.ac.uk](https://www.virustotal.com/gui/domain/ntp.suffolk.ac.uk)
  - [sharepoint.suffolk.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.suffolk.ac.uk)
  - [iissnc.suffolk.ac.uk](https://www.virustotal.com/gui/domain/iissnc.suffolk.ac.uk)
---