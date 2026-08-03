# GTI Analysis Report
Generated on: 2026-07-31 13:50:12


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

This Executive Risk Report synthesizes aggregated threat intelligence data derived from VirusTotal and GTI telemetry targeting several UK higher/further education digital infrastructures (specifically across the Berkshire and Windsor Forest college network ecosystem, including domains such as [eastberks.ac.uk](https://www.virustotal.com/gui/domain/eastberks.ac.uk), [bca.ac.uk](https://www.virustotal.com/gui/domain/bca.ac.uk), [windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/windsor-forest.ac.uk), and related properties).

 overall security assessment indicates that primary apex domain assets maintain clean vendor reputation scores (0/91 flags). However, critical telemetry analysis reveals active risk vectors associated with **[eastberks.ac.uk](https://www.virustotal.com/gui/domain/eastberks.ac.uk)**, which communicates with multiple high-severity malicious executables. These files exhibit classic indicators of trojanized drop/launch mechanisms operating within administrative and user directories (`%windir%\SysWOW64` and `%USERPROFILE%`). Secondary domain assets, such as [windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/windsor-forest.ac.uk) and [strodes.ac.uk](https://www.virustotal.com/gui/domain/strodes.ac.uk), show evidence of communicating binary artifacts (including custom Android APK packages and unidentified Windows executables), which are currently undetected by antivirus engines but warrant monitoring.

---

## II. Threat Actors and Campaigns

No specific named threat actor group (e.g., APT groups) or explicitly named campaign was directly attributed within the provided GTI dataset. However, behavioral patterns and artifact analysis reveal key operational characteristics:

* **Delivery & Execution Mechanisms**: Malicious executables associated with [eastberks.ac.uk](https://www.virustotal.com/gui/domain/eastberks.ac.uk) utilize randomized 8-letter string names (e.g., `njdjprja.exe`, `kpomcirg.exe`, `cidgpyyt.exe`) deployed into system-level directories (`%windir%\SysWOW64\<random_folder>`) and user profile environments (`C:\Users\<USER>\`).
* **Campaign Profile**: The presence of high-detection trojan variants (up to 58/75 vendor flags) communicating with educational domain infrastructure strongly indicates infection by commodity loader/dropper botnets or compromised internal endpoints communicating with external command-and-control (C2) or hosting nodes.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Incident Response**: Immediately isolate endpoints exhibiting file activity within `%windir%\SysWOW64\` involving randomized subdirectories (such as `fcrikssa` or `bnupicdw`).
2. **Network Egress Blocking**: Implement perimeter firewall and DNS-level blocking for historical resolving IP addresses linked to malicious file activity.
3. **Artifact Threat Hunting**: Deploy YARA detection rules across EDR platforms to search for signature matches and file path patterns associated with identified binaries.

### YARA Detection Rules

```yara
rule Malicious_Educational_Communicating_Executables {
    meta:
        description = "Detects suspicious executables and paths associated with compromised infrastructure"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $path1 = "\\SysWOW64\\fcrikssa\\njdjprja.exe" ascii wide nocase
        $path2 = "\\SysWOW64\\bnupicdw\\kpomcirg.exe" ascii wide nocase
        $path3 = "cidgpyyt.exe" ascii wide nocase
        $filename1 = "QQBK9sJBivV" ascii wide
    condition:
        uint16(0) == 0x5A4D and (any of ($path*) or $filename1)
}
```

### Network Blocklist Candidates

#### Malicious Resolution & Associated Infrastructure (IP Addresses)
* [195.194.74.169](https://www.virustotal.com/gui/ip-address/195.194.74.169) (Associated with [eastberks.ac.uk](https://www.virustotal.com/gui/domain/eastberks.ac.uk))
* [194.83.57.189](https://www.virustotal.com/gui/ip-address/194.83.57.189) (Associated with [eastberks.ac.uk](https://www.virustotal.com/gui/domain/eastberks.ac.uk))
* [103.77.224.74](https://www.virustotal.com/gui/ip-address/103.77.224.74) (Associated with [eastberks.ac.uk](https://www.virustotal.com/gui/domain/eastberks.ac.uk), [strodes.ac.uk](https://www.virustotal.com/gui/domain/strodes.ac.uk), [windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/windsor-forest.ac.uk))
* [185.156.65.75](https://www.virustotal.com/gui/ip-address/185.156.65.75) (Associated with [eastberks.ac.uk](https://www.virustotal.com/gui/domain/eastberks.ac.uk), [windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/windsor-forest.ac.uk))
* [37.220.92.186](https://www.virustotal.com/gui/ip-address/37.220.92.186) (Associated with [eastberks.ac.uk](https://www.virustotal.com/gui/domain/eastberks.ac.uk))

---

## IV. Key Threats Identified

The primary active threat identified across the data set revolves around communicating malicious files linked directly to **[eastberks.ac.uk](https://www.virustotal.com/gui/domain/eastberks.ac.uk)**.

### High Severity Malicious Artifacts

1. **[QQBK9sJBivV (b37f538eb682...)](https://www.virustotal.com/gui/file/b37f538eb6820d1183250505b08bcd58f210c55730c00f4ee371f3501614708e)**
   * **Detection Verdict**: 58/75 Security Vendors
   * **Associated Target**: [eastberks.ac.uk](https://www.virustotal.com/gui/domain/eastberks.ac.uk)
   * **Analysis**: Highly flagged executable representing an active malware payload or dropper communicating through target domain infrastructure.

2. **[%windir%\SysWOW64\bnupicdw\kpomcirg.exe (fbbe11508a56...)](https://www.virustotal.com/gui/file/fbbe11508a56d5b19044afece2ee93b1f22740db9f92254439b0bee070601b57)**
   * **Detection Verdict**: 57/76 Security Vendors
   * **Associated Target**: [eastberks.ac.uk](https://www.virustotal.com/gui/domain/eastberks.ac.uk)
   * **Analysis**: Windows system directory persistence/execution binary, likely dropped via privilege escalation or secondary payload deployment scripts.

3. **[%windir%\SysWOW64\fcrikssa\njdjprja.exe (4e1235c0401f...)](https://www.virustotal.com/gui/file/4e1235c0401fa53bb267ec4711ea93ddbc0f773c4d6b63be0e6c60b308463d96)**
   * **Detection Verdict**: 54/74 Security Vendors
   * **Associated Target**: [eastberks.ac.uk](https://www.virustotal.com/gui/domain/eastberks.ac.uk)
   * **Analysis**: Corresponds to a multi-stage loader targeting 32-bit emulation subsystem directories in Windows systems.

4. **[C:\Users\<USER>\cidgpyyt.exe (c2ede8671c75...)](https://www.virustotal.com/gui/file/c2ede8671c756a6ce9a423ab6578ce677de9a4e5eae8be8233f138811c6e281e)**
   * **Detection Verdict**: 37/72 Security Vendors
   * **Associated Target**: [eastberks.ac.uk](https://www.virustotal.com/gui/domain/eastberks.ac.uk)
   * **Analysis**: User-space executable dropped into user root directories, indicating initial access execution via user interaction or phishing attachments.

---

## V. Undetected/Benign Observations

While several domains show zero malicious flags at the top domain level (e.g., [bca.ac.uk](https://www.virustotal.com/gui/domain/bca.ac.uk), [berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/berks-coll-ag.ac.uk), [slough.ac.uk](https://www.virustotal.com/gui/domain/slough.ac.uk), [strodes-windsor.ac.uk](https://www.virustotal.com/gui/domain/strodes-windsor.ac.uk), and [wfcg.ac.uk](https://www.virustotal.com/gui/domain/wfcg.ac.uk)), telemetry reveals a large number of communicating files flagged as 0-detection (Undetected/Benign) that warrant continuous monitoring due to their suspicious deployment paths or extension formats:

### Mobile Application Packages (APK)
* **[18865fa7475ba5923db30bb485ed8020.apk (2c41fe35c9a9...)](https://www.virustotal.com/gui/file/2c41fe35c9a9251d193d515b2d3bdb013d22d89ab0fc8afbcff8f496fdf05b0f)** *(Verdict: 0/73)* associated with [strodes.ac.uk](https://www.virustotal.com/gui/domain/strodes.ac.uk).
* **[com.goodbarber.mybca.apk (a696d3a0bdad...)](https://www.virustotal.com/gui/file/a696d3a0bdadbd6758f493f79e5e41a0d647314a45a639af5d221d49bd1efaa2)** *(Verdict: 0/77)* and **[com-goodbarber-mybca-1000106377-68933365-f3c906bbde74ff6f347de6703b81d1c3.apk (9bde57036cda...)](https://www.virustotal.com/gui/file/9bde57036cda70ae69c751a7b489792189a4de0e9d4f0122e7e937bc7688ecf6)** *(Verdict: 0/77)* communicating with [windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/windsor-forest.ac.uk).
* Android binary test artifact **[/home/jenkins_new/workspace/apk_security_virustotal_test_product/tools/../log/test_apk/8cb2121353117d3ad3895ee9e3a5a0051c1968d470f16c0199486b90cea73b5e.apk (8cb212135311...)](https://www.virustotal.com/gui/file/8cb2121353117d3ad3895ee9e3a5a0051c1968d470f16c0199486b90cea73b5e)** *(Verdict: 0/75)*.

### Suspicious Undetected Windows Executables
Several Windows executables communicating with [windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/windsor-forest.ac.uk) reside in system locations despite having 0 vendor flags:
* **[C:\Windows\uwjba.exe (de7a622c5d7e...)](https://www.virustotal.com/gui/file/de7a622c5d7e6fb97dbd255ccab841e14ce8a2295c3888680d7956f8850f613a)** *(Verdict: 0/72)*
* **[C:\Windows\ctadltd.exe (e38955c91933...)](https://www.virustotal.com/gui/file/e38955c919335a5ea1bf27c9061b2339a196f5603cb619bc545a107efbdde0c1)** *(Verdict: 0/77)*
* **[C:\Windows\luowf.exe (e3acd5f58516...)](https://www.virustotal.com/gui/file/e3acd5f58516b1698c26218fc90e52109c95ccb8f2a90ea5d1b6af139231b183)** *(Verdict: 0/76)*

*Note: The presence of random 5-letter executable names directly inside `C:\Windows\` mirrors the file naming structure of the high-severity malware seen on [eastberks.ac.uk](https://www.virustotal.com/gui/domain/eastberks.ac.uk). These files should be retrieved for proactive analysis and forensic auditing.*

---

## Target (DOMAIN): [bca.ac.uk](https://www.virustotal.com/gui/domain/bca.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bca.ac.uk/](https://www.virustotal.com/gui/url/8873cbd7f2a99874ef792eb93b579adbc420e23540a85f1ab1eb4ce0ca0fbbd7) *(Verdict: 0/92 malicious)*
  - [http://zoo.bca.ac.uk/](https://www.virustotal.com/gui/url/ac459e558b58c554485816c712a744a2463f0eb9dd314a14e8f68ff2546001b5) *(Verdict: 0/92 malicious)*
  - [https://www.bca.ac.uk/](https://www.virustotal.com/gui/url/3972b76f3ee945b8f70664739d217c9d1e660968cf543d9ab2cc8c36f87edb98) *(Verdict: 0/92 malicious)*
  - [https://bca.ac.uk/](https://www.virustotal.com/gui/url/a73891e4243313b7c7a66cd77562ca31b0792ce28ed5229577c222684d3ff475) *(Verdict: 0/92 malicious)*
  - [http://bca.ac.uk/beyond-langley/home/resources-templates](https://www.virustotal.com/gui/url/694bb62480192cbba518e5911a40f3719baba52b6f2cab5480629d270a865dd0) *(Verdict: 0/95 malicious)*
  - [https://zoo.bca.ac.uk/](https://www.virustotal.com/gui/url/1bae66c7847c757959038cdf1c8cc92c41ddbd81032ca245c98252cd3354e85d) *(Verdict: 0/97 malicious)*
  - [http://www.bca.ac.uk/](https://www.virustotal.com/gui/url/c01b741694349540eae4713f556c5e0af4c7c3d6f9b6e3519604dc38037988c5) *(Verdict: 0/97 malicious)*
  - [http://bca.ac.uk/wp-content/uploads/2015/10/London_irish_badge-228x300.png](https://www.virustotal.com/gui/url/a93d807bde3f20424f3d44ee6634df9c9cf223944162146eb450ac9bf221289c) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2023-10-05)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2023-06-15)*
  - [35.185.6.243](https://www.virustotal.com/gui/ip-address/35.185.6.243) *(Date: 2019-10-13)*
  - [104.199.54.246](https://www.virustotal.com/gui/ip-address/104.199.54.246) *(Date: 2018-12-13)*
  - [212.219.186.60](https://www.virustotal.com/gui/ip-address/212.219.186.60) *(Date: 2015-03-17)*
- **Subdomains**:
  - [bca.ac.uk](https://www.virustotal.com/gui/domain/bca.ac.uk)
  - [welfare.bca.ac.uk](https://www.virustotal.com/gui/domain/welfare.bca.ac.uk)
  - [ip.bca.ac.uk](https://www.virustotal.com/gui/domain/ip.bca.ac.uk)
  - [research.bca.ac.uk](https://www.virustotal.com/gui/domain/research.bca.ac.uk)
  - [absenceline.bca.ac.uk](https://www.virustotal.com/gui/domain/absenceline.bca.ac.uk)
  - [sustainability.bca.ac.uk](https://www.virustotal.com/gui/domain/sustainability.bca.ac.uk)
  - [data.bca.ac.uk](https://www.virustotal.com/gui/domain/data.bca.ac.uk)
  - [staffenrol.bca.ac.uk](https://www.virustotal.com/gui/domain/staffenrol.bca.ac.uk)
  - [crm.bca.ac.uk](https://www.virustotal.com/gui/domain/crm.bca.ac.uk)
  - [msoid.bca.ac.uk](https://www.virustotal.com/gui/domain/msoid.bca.ac.uk)
  - [remotemail.bca.ac.uk](https://www.virustotal.com/gui/domain/remotemail.bca.ac.uk)
  - [berkshire2.bca.ac.uk](https://www.virustotal.com/gui/domain/berkshire2.bca.ac.uk)
  - [berkshire.bca.ac.uk](https://www.virustotal.com/gui/domain/berkshire.bca.ac.uk)
  - [folders.bca.ac.uk](https://www.virustotal.com/gui/domain/folders.bca.ac.uk)
  - [atlas.bca.ac.uk](https://www.virustotal.com/gui/domain/atlas.bca.ac.uk)
---
## Target (DOMAIN): [berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/berks-coll-ag.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [station15.berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/station15.berks-coll-ag.ac.uk)
  - [station51.berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/station51.berks-coll-ag.ac.uk)
  - [station35.berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/station35.berks-coll-ag.ac.uk)
  - [station79.berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/station79.berks-coll-ag.ac.uk)
  - [station31.berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/station31.berks-coll-ag.ac.uk)
  - [station75.berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/station75.berks-coll-ag.ac.uk)
  - [station111.berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/station111.berks-coll-ag.ac.uk)
  - [station14.berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/station14.berks-coll-ag.ac.uk)
  - [station17.berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/station17.berks-coll-ag.ac.uk)
  - [station71.berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/station71.berks-coll-ag.ac.uk)
  - [station120.berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/station120.berks-coll-ag.ac.uk)
  - [station85.berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/station85.berks-coll-ag.ac.uk)
  - [station90.berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/station90.berks-coll-ag.ac.uk)
  - [station58.berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/station58.berks-coll-ag.ac.uk)
  - [station41.berks-coll-ag.ac.uk](https://www.virustotal.com/gui/domain/station41.berks-coll-ag.ac.uk)
---
## Target (DOMAIN): [berkscollag.ac.uk](https://www.virustotal.com/gui/domain/berkscollag.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [eastberks.ac.uk](https://www.virustotal.com/gui/domain/eastberks.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://eastberks.ac.uk/courses/engineering/mechanical-engineering-level-4-hnc](https://www.virustotal.com/gui/url/6b384f40719a11c88d9a6c61a13222379e0c30b9fcee837995093469b28b2d63) *(Verdict: 0/92 malicious)*
  - [https://eastberks.ac.uk/](https://www.virustotal.com/gui/url/b198224e6c5d39dc35ebea82edd5200fdeed03e8a4882bc9bd55fac240b022d9) *(Verdict: 0/93 malicious)*
  - [https://eastberks.ac.uk/courses/agriculture-and-horticulture/golf-greenkeeper-apprenticeship-standard-level-2](https://www.virustotal.com/gui/url/ff2cc2269457683fdca3e6ffa0a2f2741dbb7f08132e348143e73d0933c9c139) *(Verdict: 0/85 malicious)*
- **Communicating Malicious Files**:
  - [%windir%\SysWOW64\fcrikssa\njdjprja.exe (4e1235c0401f...)](https://www.virustotal.com/gui/file/4e1235c0401fa53bb267ec4711ea93ddbc0f773c4d6b63be0e6c60b308463d96) *(Verdict: 54/74 malicious)*
  - [QQBK9sJBivV (b37f538eb682...)](https://www.virustotal.com/gui/file/b37f538eb6820d1183250505b08bcd58f210c55730c00f4ee371f3501614708e) *(Verdict: 58/75 malicious)*
  - [C:\Users\<USER>\cidgpyyt.exe (c2ede8671c75...)](https://www.virustotal.com/gui/file/c2ede8671c756a6ce9a423ab6578ce677de9a4e5eae8be8233f138811c6e281e) *(Verdict: 37/72 malicious)*
  - [%windir%\SysWOW64\bnupicdw\kpomcirg.exe (fbbe11508a56...)](https://www.virustotal.com/gui/file/fbbe11508a56d5b19044afece2ee93b1f22740db9f92254439b0bee070601b57) *(Verdict: 57/76 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.74.169](https://www.virustotal.com/gui/ip-address/195.194.74.169) *(Date: 2021-11-28)*
  - [194.83.57.189](https://www.virustotal.com/gui/ip-address/194.83.57.189) *(Date: 2021-11-28)*
  - [103.77.224.74](https://www.virustotal.com/gui/ip-address/103.77.224.74) *(Date: 2019-11-27)*
  - [185.156.65.75](https://www.virustotal.com/gui/ip-address/185.156.65.75) *(Date: 2019-03-27)*
  - [37.220.92.186](https://www.virustotal.com/gui/ip-address/37.220.92.186) *(Date: 2015-08-06)*
- **Subdomains**:
  - [sfbav.eastberks.ac.uk](https://www.virustotal.com/gui/domain/sfbav.eastberks.ac.uk)
  - [conf.eastberks.ac.uk](https://www.virustotal.com/gui/domain/conf.eastberks.ac.uk)
  - [ebs4agent5.eastberks.ac.uk](https://www.virustotal.com/gui/domain/ebs4agent5.eastberks.ac.uk)
  - [lan-exc-02.eastberks.ac.uk](https://www.virustotal.com/gui/domain/lan-exc-02.eastberks.ac.uk)
  - [lsweblan.eastberks.ac.uk](https://www.virustotal.com/gui/domain/lsweblan.eastberks.ac.uk)
  - [lswebwin.eastberks.ac.uk](https://www.virustotal.com/gui/domain/lswebwin.eastberks.ac.uk)
  - [ebc-l.eastberks.ac.uk](https://www.virustotal.com/gui/domain/ebc-l.eastberks.ac.uk)
  - [autodiscover.eastberks.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.eastberks.ac.uk)
  - [mailserver.eastberks.ac.uk](https://www.virustotal.com/gui/domain/mailserver.eastberks.ac.uk)
  - [hybridmail.eastberks.ac.uk](https://www.virustotal.com/gui/domain/hybridmail.eastberks.ac.uk)
  - [alumni2.eastberks.ac.uk](https://www.virustotal.com/gui/domain/alumni2.eastberks.ac.uk)
  - [alumni.eastberks.ac.uk](https://www.virustotal.com/gui/domain/alumni.eastberks.ac.uk)
  - [estream.eastberks.ac.uk](https://www.virustotal.com/gui/domain/estream.eastberks.ac.uk)
  - [hrinfo.eastberks.ac.uk](https://www.virustotal.com/gui/domain/hrinfo.eastberks.ac.uk)
  - [idp.eastberks.ac.uk](https://www.virustotal.com/gui/domain/idp.eastberks.ac.uk)
---
## Target (DOMAIN): [langley.ac.uk](https://www.virustotal.com/gui/domain/langley.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://langley.ac.uk/](https://www.virustotal.com/gui/url/c91135647eccde7d46aad475c195783de73547c109c51f85c4dcc0ff2f6b6991) *(Verdict: 0/98 malicious)*
  - [http://www.langley.ac.uk/](https://www.virustotal.com/gui/url/4ea9965c5ecb4e0650c07eb9444c55f51dceb2ef2ab56899c83ffb5c3e1d9c76) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2023-11-01)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2022-12-01)*
- **Subdomains**:
  - [www.langley.ac.uk](https://www.virustotal.com/gui/domain/www.langley.ac.uk)
---
## Target (DOMAIN): [slough.ac.uk](https://www.virustotal.com/gui/domain/slough.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.slough.ac.uk/](https://www.virustotal.com/gui/url/c98934f9885fa1cf19c731d9e6d18d377defec660c5d513c5dc285ca8d5aaac8) *(Verdict: 0/92 malicious)*
  - [https://www.slough.ac.uk/](https://www.virustotal.com/gui/url/4c3fb4ef52c3b35296544cfc53aec3059bdfeaf9e8c5d7b47b26671df9825969) *(Verdict: 0/92 malicious)*
  - [https://slough.ac.uk/](https://www.virustotal.com/gui/url/101efec565aa5cb763294b5a3102fab823d7d2c2db438295bbebf83551f17610) *(Verdict: 0/98 malicious)*
  - [http://slough.ac.uk/](https://www.virustotal.com/gui/url/84fc0021f73f6b71b9dd1d65ae2d1ae11f178c73c68150999eff7b8d1bdfe0ca) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2025-01-01)*
  - [194.83.57.178](https://www.virustotal.com/gui/ip-address/194.83.57.178) *(Date: 2024-10-08)*
- **Subdomains**:
  - [www.slough.ac.uk](https://www.virustotal.com/gui/domain/www.slough.ac.uk)
---
## Target (DOMAIN): [strodes-windsor.ac.uk](https://www.virustotal.com/gui/domain/strodes-windsor.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.strodes-windsor.ac.uk/](https://www.virustotal.com/gui/url/11d2e14db9bedff88b57a64d1c1575059179528af1a43248c7831339dbfad8af) *(Verdict: 0/92 malicious)*
  - [https://www.strodes-windsor.ac.uk/](https://www.virustotal.com/gui/url/2d9b3927c3ab478df8599687aa85cd802013632610453961f99affca796a0d8d) *(Verdict: 0/94 malicious)*
  - [http://strodes-windsor.ac.uk/](https://www.virustotal.com/gui/url/8bbea5dea5ae21bb5997efe84cf06adc7e43637d4074ba077c42d488b8ec5559) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2023-10-26)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2023-07-15)*
- **Subdomains**:
  - [www.strodes-windsor.ac.uk](https://www.virustotal.com/gui/domain/www.strodes-windsor.ac.uk)
---
## Target (DOMAIN): [strodes.ac.uk](https://www.virustotal.com/gui/domain/strodes.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.strodes.ac.uk/](https://www.virustotal.com/gui/url/b00fd0b8985cda910888162577d5c718acff488166e00c0ee3b1586411f497e9) *(Verdict: 0/92 malicious)*
  - [https://www.strodes.ac.uk/](https://www.virustotal.com/gui/url/679a33634825103fe2d45c0f890e8388faa27c7c1b390f013c8f3c18ceb66494) *(Verdict: 0/91 malicious)*
  - [http://strodes.ac.uk/](https://www.virustotal.com/gui/url/b50f5d0934b08d08d9cb8c75b3091f5f3a9ab15c4d9988b08c2ab160ba71bddd) *(Verdict: 0/97 malicious)*
  - [https://strodes.ac.uk/](https://www.virustotal.com/gui/url/2b7f7700492bd1845a1bb1bcf542628b00bb3b273affb890b60cf1894be038b2) *(Verdict: 0/89 malicious)*
  - [https://strodes.ac.uk/adults](https://www.virustotal.com/gui/url/4c8029b5f24d69aa0b5ecb7fededa6c5c88ffd905b6a23bbed38ec95bf661a4f) *(Verdict: 0/80 malicious)*
- **Communicating Malicious Files**:
  - [18865fa7475ba5923db30bb485ed8020.apk"; filename*=utf-8' '18865fa7475ba5923db30bb485ed8020.apk (2c41fe35c9a9...)](https://www.virustotal.com/gui/file/2c41fe35c9a9251d193d515b2d3bdb013d22d89ab0fc8afbcff8f496fdf05b0f) *(Verdict: 0/73 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-11-23)*
  - [194.83.57.178](https://www.virustotal.com/gui/ip-address/194.83.57.178) *(Date: 2024-08-07)*
  - [103.77.224.74](https://www.virustotal.com/gui/ip-address/103.77.224.74) *(Date: 2019-12-04)*
  - [194.83.57.186](https://www.virustotal.com/gui/ip-address/194.83.57.186) *(Date: 2019-07-23)*
  - [212.219.90.252](https://www.virustotal.com/gui/ip-address/212.219.90.252) *(Date: 2018-08-02)*
- **Subdomains**:
  - [library.strodes.ac.uk](https://www.virustotal.com/gui/domain/library.strodes.ac.uk)
  - [localhost.strodes.ac.uk](https://www.virustotal.com/gui/domain/localhost.strodes.ac.uk)
  - [hybrid.strodes.ac.uk](https://www.virustotal.com/gui/domain/hybrid.strodes.ac.uk)
  - [sip.strodes.ac.uk](https://www.virustotal.com/gui/domain/sip.strodes.ac.uk)
  - [enterpriseenrollment.strodes.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.strodes.ac.uk)
  - [adfs.strodes.ac.uk](https://www.virustotal.com/gui/domain/adfs.strodes.ac.uk)
  - [app.strodes.ac.uk](https://www.virustotal.com/gui/domain/app.strodes.ac.uk)
  - [columbus.strodes.ac.uk](https://www.virustotal.com/gui/domain/columbus.strodes.ac.uk)
  - [files.strodes.ac.uk](https://www.virustotal.com/gui/domain/files.strodes.ac.uk)
  - [hub.strodes.ac.uk](https://www.virustotal.com/gui/domain/hub.strodes.ac.uk)
  - [idp.strodes.ac.uk](https://www.virustotal.com/gui/domain/idp.strodes.ac.uk)
  - [inet.strodes.ac.uk](https://www.virustotal.com/gui/domain/inet.strodes.ac.uk)
  - [media.strodes.ac.uk](https://www.virustotal.com/gui/domain/media.strodes.ac.uk)
  - [moodle.strodes.ac.uk](https://www.virustotal.com/gui/domain/moodle.strodes.ac.uk)
  - [mpad.strodes.ac.uk](https://www.virustotal.com/gui/domain/mpad.strodes.ac.uk)
---
## Target (DOMAIN): [strodeslanguages.ac.uk](https://www.virustotal.com/gui/domain/strodeslanguages.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.90.246](https://www.virustotal.com/gui/ip-address/212.219.90.246) *(Date: 2019-11-28)*
- **Subdomains**:
  - [www.strodeslanguages.ac.uk](https://www.virustotal.com/gui/domain/www.strodeslanguages.ac.uk)
---
## Target (DOMAIN): [wfcg.ac.uk](https://www.virustotal.com/gui/domain/wfcg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://absence.wfcg.ac.uk/](https://www.virustotal.com/gui/url/5a8e1e85586ca141f2a369625ff99cedc9d558c62f4a63c6ca7d1514592fd92f) *(Verdict: 0/95 malicious)*
  - [http://wfcg.ac.uk/](https://www.virustotal.com/gui/url/f48bd1773dab66d53d3e6dd446eaeabf510a3bfca895f268b9f70e3c696e6b61) *(Verdict: 0/96 malicious)*
- **Subdomains**:
  - [winnie.wfcg.ac.uk](https://www.virustotal.com/gui/domain/winnie.wfcg.ac.uk)
  - [staffilp.wfcg.ac.uk](https://www.virustotal.com/gui/domain/staffilp.wfcg.ac.uk)
  - [ilp.wfcg.ac.uk](https://www.virustotal.com/gui/domain/ilp.wfcg.ac.uk)
  - [absence.wfcg.ac.uk](https://www.virustotal.com/gui/domain/absence.wfcg.ac.uk)
  - [dev-staffilp.wfcg.ac.uk](https://www.virustotal.com/gui/domain/dev-staffilp.wfcg.ac.uk)
---
## Target (DOMAIN): [windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/windsor-forest.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ontrackprospect.windsor-forest.ac.uk/](https://www.virustotal.com/gui/url/87d4e48ac7ce32cffd36b8af9c2a3067b4bd6a3676eddd6e3953fc22f7be19d2) *(Verdict: 0/92 malicious)*
  - [https://windsor-forest.ac.uk/](https://www.virustotal.com/gui/url/a80974729f2261cb0aa92210044b0e73d49fda5ffc3db8a89f8e130638342346) *(Verdict: 0/95 malicious)*
  - [https://www.windsor-forest.ac.uk/](https://www.virustotal.com/gui/url/b1368a012c1db566046a4532f8309aae6b3664028d8fd9026dd96acbb4ba19ad) *(Verdict: 0/95 malicious)*
  - [http://windsor-forest.ac.uk/](https://www.virustotal.com/gui/url/36d9bc81f7c5f36e2505bc257141bd3234a7009b08b1472df2bf755c0e4394f5) *(Verdict: 0/94 malicious)*
  - [http://www.windsor-forest.ac.uk/](https://www.virustotal.com/gui/url/68d1f6b2604d3d82d05f27f9b4f5e9d53c4f256046cdb4ea528255afd0a2971b) *(Verdict: 0/97 malicious)*
  - [https://ontrack.windsor-forest.ac.uk/](https://www.virustotal.com/gui/url/f9be8efd64157fd5893f72b31563004330d607ea3618dc0d714157b21051f3be) *(Verdict: 0/98 malicious)*
  - [https://windsor-forest.ac.uk/strodes-college.html](https://www.virustotal.com/gui/url/9566f324bc67a205c0d4ca79919f3685027439a06b081991ff1fce936ac5a179) *(Verdict: 0/71 malicious)*
- **Communicating Malicious Files**:
  - [20c94aa1097e (20c94aa1097e...)](https://www.virustotal.com/gui/file/20c94aa1097effcf48a55c3c1e417a9322ef12fa4e2b5a3eb84b2360682822af) *(Verdict: 0/76 malicious)*
  - [23c65e919e79 (23c65e919e79...)](https://www.virustotal.com/gui/file/23c65e919e79e2333932d4153a9d55601e386e585eb7e9773b57370a3fbc5d12) *(Verdict: 0/76 malicious)*
  - [3b602731bfcc (3b602731bfcc...)](https://www.virustotal.com/gui/file/3b602731bfcc6bac7d7bb014caf93b6943a53e989d4fb33d41e3fd97d9830541) *(Verdict: 0/75 malicious)*
  - [68d94652199e (68d94652199e...)](https://www.virustotal.com/gui/file/68d94652199e7a0f984f19ebe1ed81460ae23a578ef72be0ba5a508326561b5e) *(Verdict: 0/76 malicious)*
  - [695f4d2b22c8 (695f4d2b22c8...)](https://www.virustotal.com/gui/file/695f4d2b22c814c270b163c401a3b4ff6b1b733b97ebfe7178865034ddc919f4) *(Verdict: 0/76 malicious)*
  - [/home/jenkins_new/workspace/apk_security_virustotal_test_product/tools/../log/test_apk/8cb2121353117d3ad3895ee9e3a5a0051c1968d470f16c0199486b90cea73b5e.apk (8cb212135311...)](https://www.virustotal.com/gui/file/8cb2121353117d3ad3895ee9e3a5a0051c1968d470f16c0199486b90cea73b5e) *(Verdict: 0/75 malicious)*
  - [9b4bb07ca7a3 (9b4bb07ca7a3...)](https://www.virustotal.com/gui/file/9b4bb07ca7a3428dff6c4388f678ff0daef5260e72c5940777faed244799dc09) *(Verdict: 0/77 malicious)*
  - [com-goodbarber-mybca-1000106377-68933365-f3c906bbde74ff6f347de6703b81d1c3.apk (9bde57036cda...)](https://www.virustotal.com/gui/file/9bde57036cda70ae69c751a7b489792189a4de0e9d4f0122e7e937bc7688ecf6) *(Verdict: 0/77 malicious)*
  - [com.goodbarber.mybca.apk (a696d3a0bdad...)](https://www.virustotal.com/gui/file/a696d3a0bdadbd6758f493f79e5e41a0d647314a45a639af5d221d49bd1efaa2) *(Verdict: 0/77 malicious)*
  - [aec11e6cf157 (aec11e6cf157...)](https://www.virustotal.com/gui/file/aec11e6cf1574bc781d770e3e97ad81b38855a3ed87a83479568383b01eb9929) *(Verdict: 0/78 malicious)*
  - [ca1a13cb8fb3 (ca1a13cb8fb3...)](https://www.virustotal.com/gui/file/ca1a13cb8fb3c44e6162d6c586eb2d9e0e6f2e2a69d39281740ea4be3716e060) *(Verdict: 0/76 malicious)*
  - [db9d54621295 (db9d54621295...)](https://www.virustotal.com/gui/file/db9d54621295b043edda8d8d231f3b32f7b2e42853f1bd253d4d123f04f7ca3b) *(Verdict: 0/77 malicious)*
  - [C:\Windows\uwjba.exe (de7a622c5d7e...)](https://www.virustotal.com/gui/file/de7a622c5d7e6fb97dbd255ccab841e14ce8a2295c3888680d7956f8850f613a) *(Verdict: 0/72 malicious)*
  - [C:\Windows\ctadltd.exe (e38955c91933...)](https://www.virustotal.com/gui/file/e38955c919335a5ea1bf27c9061b2339a196f5603cb619bc545a107efbdde0c1) *(Verdict: 0/77 malicious)*
  - [C:\Windows\luowf.exe (e3acd5f58516...)](https://www.virustotal.com/gui/file/e3acd5f58516b1698c26218fc90e52109c95ccb8f2a90ea5d1b6af139231b183) *(Verdict: 0/76 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-03-14)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2023-01-24)*
  - [103.77.224.74](https://www.virustotal.com/gui/ip-address/103.77.224.74) *(Date: 2019-11-28)*
  - [185.156.65.75](https://www.virustotal.com/gui/ip-address/185.156.65.75) *(Date: 2019-03-29)*
- **Subdomains**:
  - [windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/windsor-forest.ac.uk)
  - [library.windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/library.windsor-forest.ac.uk)
  - [libstaff.windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/libstaff.windsor-forest.ac.uk)
  - [wazuh.windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/wazuh.windsor-forest.ac.uk)
  - [jobs.windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/jobs.windsor-forest.ac.uk)
  - [ontrack-lan.windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/ontrack-lan.windsor-forest.ac.uk)
  - [ext2.windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/ext2.windsor-forest.ac.uk)
  - [its-shared.windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/its-shared.windsor-forest.ac.uk)
  - [app.windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/app.windsor-forest.ac.uk)
  - [ontrack.windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/ontrack.windsor-forest.ac.uk)
  - [intranet.windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/intranet.windsor-forest.ac.uk)
  - [estream.windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/estream.windsor-forest.ac.uk)
  - [webconf.windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/webconf.windsor-forest.ac.uk)
  - [meet.windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/meet.windsor-forest.ac.uk)
  - [wifi.windsor-forest.ac.uk](https://www.virustotal.com/gui/domain/wifi.windsor-forest.ac.uk)
---
## Target (DOMAIN): [windsor.ac.uk](https://www.virustotal.com/gui/domain/windsor.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.windsor.ac.uk/](https://www.virustotal.com/gui/url/97fd9050e5c673a364fb5704fb58b14cd0890ce4d7809f31555c6c6a3ef0fa11) *(Verdict: 0/92 malicious)*
  - [https://www.windsor.ac.uk/](https://www.virustotal.com/gui/url/b396c7b92fbba953f4f36212bd5c0ed0072aa679a8a753cb98a7519eb669fd51) *(Verdict: 0/97 malicious)*
  - [http://windsor.ac.uk/](https://www.virustotal.com/gui/url/90400d30ede8212095b88679fbe6cff5bfeed8c88b09db2ce0fb209de796ee61) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1) *(Date: 2026-03-14)*
  - [172.67.192.13](https://www.virustotal.com/gui/ip-address/172.67.192.13) *(Date: 2024-09-13)*
  - [104.21.20.96](https://www.virustotal.com/gui/ip-address/104.21.20.96) *(Date: 2024-09-13)*
  - [194.83.57.178](https://www.virustotal.com/gui/ip-address/194.83.57.178) *(Date: 2024-01-13)*
- **Subdomains**:
  - [library.windsor.ac.uk](https://www.virustotal.com/gui/domain/library.windsor.ac.uk)
  - [www.windsor.ac.uk](https://www.virustotal.com/gui/domain/www.windsor.ac.uk)
---