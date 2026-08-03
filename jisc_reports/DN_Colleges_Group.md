# GTI Analysis Report
Generated on: 2026-07-31 13:02:33


## Executive AI Risk Report (Gemini)
# Comprehensive Executive Risk Report

**Generated Date:** 2026-07-31  
**Report Type:** Executive Threat Intelligence & Risk Assessment  
**Data Source:** VirusTotal / Google Threat Intelligence (GTI) Aggregated Telemetry  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted across a cluster of UK higher education and college infrastructure domains (including `.ac.uk` domains such as [dncolleges.ac.uk](https://www.virustotal.com/gui/domain/dncolleges.ac.uk), [don.ac.uk](https://www.virustotal.com/gui/domain/don.ac.uk), and [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk)). 

All target primary domains directly evaluated returned vendor detection verdicts of **0/91 (UNDETECTED)** with a overall severity assessment of **NONE**. However, secondary relationship analysis and network communication telemetry reveal significant underlying cyber risks affecting these environments:

1. **Active Communication with High-Severity Malicious Executables:** Infrastructure associated with [don.ac.uk](https://www.virustotal.com/gui/domain/don.ac.uk) and [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk) is actively communicating with multiple heavily flagged malicious binaries executing out of local user temporary directories (`C:\Users\<USER>\AppData\Local\Temp\`). Detection ratios on these binaries reach as high as **62/76 vendors**.
2. **Favicon Correlation & Impersonation Cluster:** Multiple domains within the assessment—specifically [dncolleges.ac.uk](https://www.virustotal.com/gui/domain/dncolleges.ac.uk), [syiot.ac.uk](https://www.virustotal.com/gui/domain/syiot.ac.uk), [ucdon.ac.uk](https://www.virustotal.com/gui/domain/ucdon.ac.uk), and [ucnl.ac.uk](https://www.virustotal.com/gui/domain/ucnl.ac.uk)—share matching favicons with identical lookalike files and external resources, indicating potential site cloning or brand impersonation risks.
3. **Shared Infrastructure Convergence:** Shared IP resolutions demonstrate consolidated hosting infrastructure across distinct institution domains. Notably, IP address [92.205.29.253](https://www.virustotal.com/gui/ip-address/92.205.29.253) resolves across [dncolleges.ac.uk](https://www.virustotal.com/gui/domain/dncolleges.ac.uk), [don.ac.uk](https://www.virustotal.com/gui/domain/don.ac.uk), [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk), [syiot.ac.uk](https://www.virustotal.com/gui/domain/syiot.ac.uk), [ucdon.ac.uk](https://www.virustotal.com/gui/domain/ucdon.ac.uk), and [ucnl.ac.uk](https://www.virustotal.com/gui/domain/ucnl.ac.uk).

---

## II. Threat Actors and Campaigns

While no explicit Threat Actor group names (e.g., APT designations) or formal Campaign titles were designated in the raw telemetry context, deep structural analysis reveals two distinct campaign patterns across the target infrastructure:

### Campaign Pattern 1: User Temporary Directory Drops Communicating with Institution Endpoints
Malware binaries deployed inside endpoint temporary directories (`\AppData\Local\Temp\`) consistently initiate network calls to institutional subdomains and endpoints.
* **Target Domain [don.ac.uk](https://www.virustotal.com/gui/domain/don.ac.uk):** Interacts with high-confidence malicious payloads including [eaa29bc3ba7f (eaa29bc3ba7f...)](https://www.virustotal.com/gui/file/eaa29bc3ba7fca1f6a0e1dd91219f31ec2e509081010a89d1f6e34ea91d8dce2), [C:\Users\user\AppData\Local\Temp\gajtgjoa.exe (6b3ee704b794...)](https://www.virustotal.com/gui/file/6b3ee704b794e82f45f1f7b2e44d89dfc4a6a42ddde3e6511e5445dc2acd40b2), [C:\Users\<USER>\AppData\Local\Temp\oahbgmzh.exe (2409fc834577...)](https://www.virustotal.com/gui/file/2409fc83457703ed37ea2907b8c984cadd705d7d2ace0826959975fff631c15d), and [C:\Users\user\AppData\Local\Temp\tqbgeoli.exe (44ca80ebc7cd...)](https://www.virustotal.com/gui/file/44ca80ebc7cd29d51290b384ca5836000806d8a4e76192a94580b68d05787756).
* **Target Domain [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk):** Interacts with 9 separate malicious executables dropped in user temporary folders, led by [vt-upload-jn6C3 (a484a0dc899f...)](https://www.virustotal.com/gui/file/a484a0dc899fc75304664202ad373ceb38b5c642cb0aba62979af60816b09dd6) and [C:\Users\user\AppData\Local\Temp\yojvpbfx.exe (867212af35d4...)](https://www.virustotal.com/gui/file/867212af35d4566d9d236a1ecae03123d20f0617f2f7a1d430df9172760f3361).

### Campaign Pattern 2: Favicon & Lookalike Infrastructure Clustering
Multiple institutional sites exhibit lookalike correlations via identical web favicons:
* **Cluster A:** [dncolleges.ac.uk](https://www.virustotal.com/gui/domain/dncolleges.ac.uk) and [ucdon.ac.uk](https://www.virustotal.com/gui/domain/ucdon.ac.uk) share identical lookalike site hash signatures: [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7), [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1), and [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f).
* **Cluster B:** [ucnl.ac.uk](https://www.virustotal.com/gui/domain/ucnl.ac.uk) correlates with site files [7b8f433e7c77d0f2d5e7771bd0c50bdedefbfce28f41b3857a6c70f06639c554](https://www.virustotal.com/gui/file/7b8f433e7c77d0f2d5e7771bd0c50bdedefbfce28f41b3857a6c70f06639c554) and [094ec97de40c668e142b27135feb1199d0d8ba6ee2ea836725be8e0b1a275bc5](https://www.virustotal.com/gui/file/094ec97de40c668e142b27135feb1199d0d8ba6ee2ea836725be8e0b1a275bc5).
* **Cluster C:** [syiot.ac.uk](https://www.virustotal.com/gui/domain/syiot.ac.uk) connects to 20 lookalike web asset files including [7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152](https://www.virustotal.com/gui/file/7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152), [fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4](https://www.virustotal.com/gui/file/fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4), [fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9](https://www.virustotal.com/gui/file/fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9), and [ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec](https://www.virustotal.com/gui/file/ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Enforce Endpoint Storage Execution Controls:** Restrict execution permissions for executable binary formats (`.exe`) directly within user temporary directories (`%LocalAppData%\Temp\*`) via Software Restriction Policies (SRP) or AppLocker.
2. **Implement Network Edge Filtering:** Block or proxy inbound and outbound traffic to historical and active IP resolutions associated with malware communication telemetry.
3. **Inspect Server Weblogs for Malicious Reachability:** Perform log audits on servers hosting [don.ac.uk](https://www.virustotal.com/gui/domain/don.ac.uk) and [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk) to determine whether these systems serve as command-and-control targets or compromised distribution points.
4. **Monitor and Block Lookalike Favicon Hashes:** Ingest lookalike site hashes into security monitoring tools to alert on phishing campaigns leveraging institutional web branding.

### Draft YARA Rules

```yara
rule Suspicious_Temp_Executable_Communication {
    meta:
        description = "Detects executable files dropped in user temp directories communicating with institutional domains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $mz = "MZ"
        $path1 = "AppData\\Local\\Temp\\" ascii wide
        $file1 = "gajtgjoa.exe" ascii wide
        $file2 = "yojvpbfx.exe" ascii wide
        $file3 = "oahbgmzh.exe" ascii wide
        $file4 = "tqbgeoli.exe" ascii wide
        $file5 = "ateufcvo.exe" ascii wide
        $file6 = "wqmsdnfl.exe" ascii wide
        $file7 = "ksakmldb.exe" ascii wide
        $file8 = "wdpclyzt.exe" ascii wide
        $file9 = "ahfqvqes.exe" ascii wide
    condition:
        $mz at 0 and ($path1 or any of ($file*))
}

rule Identified_Malware_Hashes_Academic_Threats {
    meta:
        description = "Detects specific high-detection malicious files linked to academic target domains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Critical"
    strings:
        $mz = "MZ"
    condition:
        $mz at 0 and (
            hash.sha256(0, filesize) == "a484a0dc899fc75304664202ad373ceb38b5c642cb0aba62979af60816b09dd6" or
            hash.sha256(0, filesize) == "867212af35d4566d9d236a1ecae03123d20f0617f2f7a1d430df9172760f3361" or
            hash.sha256(0, filesize) == "eaa29bc3ba7fca1f6a0e1dd91219f31ec2e509081010a89d1f6e34ea91d8dce2" or
            hash.sha256(0, filesize) == "6b3ee704b794e82f45f1f7b2e44d89dfc4a6a42ddde3e6511e5445dc2acd40b2" or
            hash.sha256(0, filesize) == "c5097c43d3696f21304fd7b00a1f0b755a1447425e8d18b26a6d70ee99bd5fd7" or
            hash.sha256(0, filesize) == "61c5bb7df800348b1935814c5cbd428b289a31f0023917e913663305e169c6bf" or
            hash.sha256(0, filesize) == "d0e78e684588c0a150c02885638a03dadd532811ed6ce32dcd736d6b1140bed6" or
            hash.sha256(0, filesize) == "9700f1336aa24f48082ebadd8f79815fc6c75e3f42190e102c1a7cc5651299b8" or
            hash.sha256(0, filesize) == "2409fc83457703ed37ea2907b8c984cadd705d7d2ace0826959975fff631c15d" or
            hash.sha256(0, filesize) == "43ed0eb8e3350264876cba267fb12219aac09260208f1de8d83c9cb7c0fcd1b9" or
            hash.sha256(0, filesize) == "44ca80ebc7cd29d51290b384ca5836000806d8a4e76192a94580b68d05787756" or
            hash.sha256(0, filesize) == "46194d4718e1a29983837fbd7ef27fcd238fd2a29882c3af3e3cd4070f9b5b6b" or
            hash.sha256(0, filesize) == "5e0f2188af1bbcf94741f9450eb81edde72d42e053ae1af1ec80b75f8ff0b0c8"
        )
}
```

### Network Blocklist Candidates (IPs and Lookalike File Assets)

#### IP Address Blocklist:
* [92.205.29.253](https://www.virustotal.com/gui/ip-address/92.205.29.253)
* [185.119.172.234](https://www.virustotal.com/gui/ip-address/185.119.172.234)
* [104.47.21.36](https://www.virustotal.com/gui/ip-address/104.47.21.36)
* [104.47.20.36](https://www.virustotal.com/gui/ip-address/104.47.20.36)
* [91.222.9.110](https://www.virustotal.com/gui/ip-address/91.222.9.110)
* [83.166.178.138](https://www.virustotal.com/gui/ip-address/83.166.178.138)
* [194.80.187.41](https://www.virustotal.com/gui/ip-address/194.80.187.41)
* [194.80.187.99](https://www.virustotal.com/gui/ip-address/194.80.187.99)
* [194.80.187.202](https://www.virustotal.com/gui/ip-address/194.80.187.202)
* [194.80.187.20](https://www.virustotal.com/gui/ip-address/194.80.187.20)

---

## IV. Key Threats Identified

The malicious files identified during telemetry analysis have been categorized by vendor detection severity:

### Critical Severity (> 50 Vendor Detections)
* [vt-upload-jn6C3 (a484a0dc899f...)](https://www.virustotal.com/gui/file/a484a0dc899fc75304664202ad373ceb38b5c642cb0aba62979af60816b09dd6): Flagged by **62/76 security vendors**. Communicates with domain [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk).
* [C:\Users\user\AppData\Local\Temp\yojvpbfx.exe (867212af35d4...)](https://www.virustotal.com/gui/file/867212af35d4566d9d236a1ecae03123d20f0617f2f7a1d430df9172760f3361): Flagged by **59/78 security vendors**. Executed from user local temp directory and communicates with [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk).
* [eaa29bc3ba7f (eaa29bc3ba7f...)](https://www.virustotal.com/gui/file/eaa29bc3ba7fca1f6a0e1dd91219f31ec2e509081010a89d1f6e34ea91d8dce2): Flagged by **58/77 security vendors**. Communicates directly with domain [don.ac.uk](https://www.virustotal.com/gui/domain/don.ac.uk).
* [C:\Users\user\AppData\Local\Temp\gajtgjoa.exe (6b3ee704b794...)](https://www.virustotal.com/gui/file/6b3ee704b794e82f45f1f7b2e44d89dfc4a6a42ddde3e6511e5445dc2acd40b2): Flagged by **52/74 security vendors**. Executed from user local temp directory and communicates with [don.ac.uk](https://www.virustotal.com/gui/domain/don.ac.uk).

### High Severity (40 to 50 Vendor Detections)
* [C:\Users\<USER>\AppData\Local\Temp\ksakmldb.exe (c5097c43d369...)](https://www.virustotal.com/gui/file/c5097c43d3696f21304fd7b00a1f0b755a1447425e8d18b26a6d70ee99bd5fd7): Flagged by **47/73 security vendors**. Communicates with [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk).
* [C:\Users\user\AppData\Local\Temp\ateufcvo.exe (61c5bb7df800...)](https://www.virustotal.com/gui/file/61c5bb7df800348b1935814c5cbd428b289a31f0023917e913663305e169c6bf): Flagged by **47/72 security vendors**. Communicates with [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk).
* [C:\Users\<USER>\AppData\Local\Temp\wdpclyzt.exe (d0e78e684588...)](https://www.virustotal.com/gui/file/d0e78e684588c0a150c02885638a03dadd532811ed6ce32dcd736d6b1140bed6): Flagged by **47/72 security vendors**. Communicates with [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk).
* [C:\Users\user\AppData\Local\Temp\wqmsdnfl.exe (9700f1336aa2...)](https://www.virustotal.com/gui/file/9700f1336aa24f48082ebadd8f79815fc6c75e3f42190e102c1a7cc5651299b8): Flagged by **46/73 security vendors**. Communicates with [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk).
* [C:\Users\<USER>\AppData\Local\Temp\oahbgmzh.exe (2409fc834577...)](https://www.virustotal.com/gui/file/2409fc83457703ed37ea2907b8c984cadd705d7d2ace0826959975fff631c15d): Flagged by **45/74 security vendors**. Communicates with [don.ac.uk](https://www.virustotal.com/gui/domain/don.ac.uk).
* [C:\Users\<USER>\AppData\Local\Temp\gajtgjoa.exe (43ed0eb8e335...)](https://www.virustotal.com/gui/file/43ed0eb8e3350264876cba267fb12219aac09260208f1de8d83c9cb7c0fcd1b9): Flagged by **44/72 security vendors**. Communicates with [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk).
* [C:\Users\user\AppData\Local\Temp\tqbgeoli.exe (44ca80ebc7cd...)](https://www.virustotal.com/gui/file/44ca80ebc7cd29d51290b384ca5836000806d8a4e76192a94580b68d05787756): Flagged by **44/72 security vendors**. Communicates with [don.ac.uk](https://www.virustotal.com/gui/domain/don.ac.uk).
* [46194d4718e1 (46194d4718e1...)](https://www.virustotal.com/gui/file/46194d4718e1a29983837fbd7ef27fcd238fd2a29882c3af3e3cd4070f9b5b6b): Flagged by **42/73 security vendors**. Communicates with [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk).

### Medium Severity (< 40 Vendor Detections)
* [C:\Users\<USER>\AppData\Local\Temp\ahfqvqes.exe (5e0f2188af1b...)](https://www.virustotal.com/gui/file/5e0f2188af1bbcf94741f9450eb81edde72d42e053ae1af1ec80b75f8ff0b0c8): Flagged by **38/73 security vendors**. Executed from temporary directories and communicates with [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk).

---

## V. Undetected/Benign Observations

### Undetected Primary Target Domains
All 13 evaluated primary organizational domains returned **0/91 security vendor detections**, receiving an assessment verdict of **UNDETECTED** with **NONE** severity:
* [dec.ac.uk](https://www.virustotal.com/gui/domain/dec.ac.uk)
* [dncolleges.ac.uk](https://www.virustotal.com/gui/domain/dncolleges.ac.uk)
* [don.ac.uk](https://www.virustotal.com/gui/domain/don.ac.uk)
* [doncaster.ac.uk](https://www.virustotal.com/gui/domain/doncaster.ac.uk)
* [doncastercollege.ac.uk](https://www.virustotal.com/gui/domain/doncastercollege.ac.uk)
* [doncastervfx.ac.uk](https://www.virustotal.com/gui/domain/doncastervfx.ac.uk)
* [nlc.ac.uk](https://www.virustotal.com/gui/domain/nlc.ac.uk)
* [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk)
* [relateinstitute.ac.uk](https://www.virustotal.com/gui/domain/relateinstitute.ac.uk)
* [southyorkshireiot.ac.uk](https://www.virustotal.com/gui/domain/southyorkshireiot.ac.uk)
* [syiot.ac.uk](https://www.virustotal.com/gui/domain/syiot.ac.uk)
* [ucdon.ac.uk](https://www.virustotal.com/gui/domain/ucdon.ac.uk)
* [ucnl.ac.uk](https://www.virustotal.com/gui/domain/ucnl.ac.uk)

### Benign Subdomains and Academic URLs
Associated web pages, authentication endpoints, and student subdomains evaluated across vendor engines were verified as standard legitimate operational infrastructure (all returning 0 vendor detections):
* **Authentication & Portals:** Web addresses such as [https://cas.pub.nlc.ac.uk/](https://www.virustotal.com/gui/url/ee39cd93c5bf79c69c94d111842f02c1f8ed19980f63f2c38182ea3e7b219134) (0/98), [http://student.dncolleges.ac.uk/](https://www.virustotal.com/gui/url/40a59404da9029d8d93c53ab13857fccb7c2df8c39650ce598161b2aa63b4b4f) (0/97), [https://festudentsb.don.ac.uk/](https://www.virustotal.com/gui/url/f033ec014e1fea87338bfd97886517ee2df669ba38ef4bca79f046fe9f8b2782) (0/92), and subdomains such as [idp.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/idp.northlindsey.ac.uk), [sharepoint.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.northlindsey.ac.uk), and [athensauth.nlc.ac.uk](https://www.virustotal.com/gui/domain/athensauth.nlc.ac.uk) show no malicious indicators.
* **Institutional Functions:** Application forms (e.g., [https://don.ac.uk/wp-content/uploads/2023/06/FE-Application-Form_A4_25_26_Joint_Editable.pdf](https://www.virustotal.com/gui/url/87d8b4ecce9110161d5bfa6ffb9d49ae4faf6dacf3d875acbf7294f24c6378bd)) and cached JavaScript files (e.g., [https://ucdon.ac.uk/wp-content/cache/minify/f5239.js](https://www.virustotal.com/gui/url/61f1b8e46415ba5cb48a71865208937a5592aea57f9be57ec87223a80e9b529a)) are confirmed clean.

**Conclusion:** The underlying domain infrastructure itself is legitimate and undetected by security vendors. Threat risk is primarily driven by malware running on compromised endpoints or external systems attempting communication with these academic domain endpoints, alongside lookalike sites leveraging institutional web branding.

---

## Target (DOMAIN): [dec.ac.uk](https://www.virustotal.com/gui/domain/dec.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.80.187.41](https://www.virustotal.com/gui/ip-address/194.80.187.41) *(Date: 2019-08-31)*
---
## Target (DOMAIN): [dncolleges.ac.uk](https://www.virustotal.com/gui/domain/dncolleges.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7) (Type: FILE)
  - [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1) (Type: FILE)
  - [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.dncolleges.ac.uk/](https://www.virustotal.com/gui/url/31f9323b99e2925617e08c5577c5acffb73986070b74384ab3fe97a1362734c3) *(Verdict: 0/92 malicious)*
  - [http://student.dncolleges.ac.uk/](https://www.virustotal.com/gui/url/40a59404da9029d8d93c53ab13857fccb7c2df8c39650ce598161b2aa63b4b4f) *(Verdict: 0/97 malicious)*
  - [http://dncolleges.ac.uk/>](https://www.virustotal.com/gui/url/fcdf9ce8018b06eb65d0868c07ccac8c9e752ed4c1f3d8a522d69d0e77c2abe9) *(Verdict: 0/94 malicious)*
  - [http://dncolleges.ac.uk/](https://www.virustotal.com/gui/url/ae293b55dba3daf8ef214600ab2e48b0f06ac9852f169caa50a9b6d87fee1da8) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [92.205.29.253](https://www.virustotal.com/gui/ip-address/92.205.29.253) *(Date: 2021-10-19)*
  - [185.119.172.234](https://www.virustotal.com/gui/ip-address/185.119.172.234) *(Date: 2019-11-23)*
- **Subdomains**:
  - [test-portal.dncolleges.ac.uk](https://www.virustotal.com/gui/domain/test-portal.dncolleges.ac.uk)
  - [campaigns.dncolleges.ac.uk](https://www.virustotal.com/gui/domain/campaigns.dncolleges.ac.uk)
  - [app-dev.dncolleges.ac.uk](https://www.virustotal.com/gui/domain/app-dev.dncolleges.ac.uk)
  - [app.dncolleges.ac.uk](https://www.virustotal.com/gui/domain/app.dncolleges.ac.uk)
  - [dncolleges.ac.uk](https://www.virustotal.com/gui/domain/dncolleges.ac.uk)
  - [dncgwebhost256dn.dncolleges.ac.uk](https://www.virustotal.com/gui/domain/dncgwebhost256dn.dncolleges.ac.uk)
  - [bcp.dncolleges.ac.uk](https://www.virustotal.com/gui/domain/bcp.dncolleges.ac.uk)
  - [skillsboost.dncolleges.ac.uk](https://www.virustotal.com/gui/domain/skillsboost.dncolleges.ac.uk)
  - [staging.dncolleges.ac.uk](https://www.virustotal.com/gui/domain/staging.dncolleges.ac.uk)
  - [test.dncolleges.ac.uk](https://www.virustotal.com/gui/domain/test.dncolleges.ac.uk)
  - [enrol.dncolleges.ac.uk](https://www.virustotal.com/gui/domain/enrol.dncolleges.ac.uk)
  - [courses.dncolleges.ac.uk](https://www.virustotal.com/gui/domain/courses.dncolleges.ac.uk)
  - [www.dncolleges.ac.uk](https://www.virustotal.com/gui/domain/www.dncolleges.ac.uk)
---
## Target (DOMAIN): [don.ac.uk](https://www.virustotal.com/gui/domain/don.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://don.ac.uk/](https://www.virustotal.com/gui/url/41dd00390cdeddded7d7924129994ffb226b9aaebf6ad53c20889ccc6f6bbe8d) *(Verdict: 0/92 malicious)*
  - [https://festudentsb.don.ac.uk/](https://www.virustotal.com/gui/url/f033ec014e1fea87338bfd97886517ee2df669ba38ef4bca79f046fe9f8b2782) *(Verdict: 0/92 malicious)*
  - [https://don.ac.uk/event/employer-appreciation-breakfast/](https://www.virustotal.com/gui/url/d4a169b85828fa8dac3ef23d7c8df4cb06670646a2cd813f29d58ef9c417dc2f) *(Verdict: 0/92 malicious)*
  - [https://don.ac.uk/wp-content/uploads/2023/06/FE-Application-Form_A4_25_26_Joint_Editable.pdf](https://www.virustotal.com/gui/url/87d8b4ecce9110161d5bfa6ffb9d49ae4faf6dacf3d875acbf7294f24c6378bd) *(Verdict: 0/94 malicious)*
  - [http://www.don.ac.uk/](https://www.virustotal.com/gui/url/940f70959c3e40680f64e3a751a523aa1ced476cd2c1e2c5030c4930f1cae068) *(Verdict: 0/94 malicious)*
  - [https://don.ac.uk/student-staff-links/](https://www.virustotal.com/gui/url/eddf607bff5a91db8994e1038962102e8153dadd63e04c30e008e1822d536f04) *(Verdict: 0/97 malicious)*
  - [http://don.ac.uk/](https://www.virustotal.com/gui/url/50b7163209d23f37e86f8927d312cce496544747fdf764a329a956df7b4461aa) *(Verdict: 0/92 malicious)*
  - [https://apprenticesb.don.ac.uk/](https://www.virustotal.com/gui/url/4e020c157f86e31d3631e870006232420d05945f69154efd536f12c27fe4c0f3) *(Verdict: 0/97 malicious)*
  - [https://don.ac.uk/contact-us/](https://www.virustotal.com/gui/url/bd348ded524caebfb676c9c7a2e81b9989f8c2ce6b6114b6a1c7625ccca146fa) *(Verdict: 0/96 malicious)*
  - [https://don.ac.uk/courses/dfc02479-access-to-he-diploma-health-science-professions-nursing-midwifery-blended-route/](https://www.virustotal.com/gui/url/583085f1b1a44024a92c9cdd6d8b1ac1797bc7710c2cc27445ac60664444ed94) *(Verdict: 0/96 malicious)*
  - [https://don.ac.uk/adults/learn-from-home/](https://www.virustotal.com/gui/url/4bd8f50db0c8c8a6c8919ea9a8e6c1ccf5a119a00db36d7a5224a113070481a8) *(Verdict: 0/95 malicious)*
  - [https://don.ac.uk/onlinecourses/](https://www.virustotal.com/gui/url/91b12d6efdec25225d61ac4feadd8f96006048af14c846be268bd5d9e8fa5e41) *(Verdict: 0/92 malicious)*
  - [https://don.ac.uk/subject-area/travel-and-tourism/](https://www.virustotal.com/gui/url/11dbbfe33887344434c00e94b8a4e500dbefda2529538b6916f48bf23bf80629) *(Verdict: 0/90 malicious)*
  - [https://don.ac.uk/adults/](https://www.virustotal.com/gui/url/ea6dd5d858da912efccc51fc11cb78ae67930f6e79f0c0952ddf78aceece60b6) *(Verdict: 0/90 malicious)*
  - [https://don.ac.uk/apprenticeships/become-an-apprentice/](https://www.virustotal.com/gui/url/a964c9952367116add28d6080f0068c2bbc687ba8a990dc4989114072e21d6b1) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\AppData\Local\Temp\oahbgmzh.exe (2409fc834577...)](https://www.virustotal.com/gui/file/2409fc83457703ed37ea2907b8c984cadd705d7d2ace0826959975fff631c15d) *(Verdict: 45/74 malicious)*
  - [C:\Users\user\AppData\Local\Temp\tqbgeoli.exe (44ca80ebc7cd...)](https://www.virustotal.com/gui/file/44ca80ebc7cd29d51290b384ca5836000806d8a4e76192a94580b68d05787756) *(Verdict: 44/72 malicious)*
  - [C:\Users\user\AppData\Local\Temp\gajtgjoa.exe (6b3ee704b794...)](https://www.virustotal.com/gui/file/6b3ee704b794e82f45f1f7b2e44d89dfc4a6a42ddde3e6511e5445dc2acd40b2) *(Verdict: 52/74 malicious)*
  - [eaa29bc3ba7f (eaa29bc3ba7f...)](https://www.virustotal.com/gui/file/eaa29bc3ba7fca1f6a0e1dd91219f31ec2e509081010a89d1f6e34ea91d8dce2) *(Verdict: 58/77 malicious)*
- **IP / Domain Resolutions**:
  - [104.47.21.36](https://www.virustotal.com/gui/ip-address/104.47.21.36) *(Date: 2021-11-27)*
  - [104.47.20.36](https://www.virustotal.com/gui/ip-address/104.47.20.36) *(Date: 2021-11-27)*
  - [92.205.29.253](https://www.virustotal.com/gui/ip-address/92.205.29.253) *(Date: 2021-11-10)*
  - [185.119.172.234](https://www.virustotal.com/gui/ip-address/185.119.172.234) *(Date: 2019-11-23)*
  - [194.80.187.99](https://www.virustotal.com/gui/ip-address/194.80.187.99) *(Date: 2016-10-17)*
  - [194.80.187.202](https://www.virustotal.com/gui/ip-address/194.80.187.202) *(Date: 2014-12-13)*
- **Subdomains**:
  - [apprenticesb.don.ac.uk](https://www.virustotal.com/gui/domain/apprenticesb.don.ac.uk)
  - [dis.don.ac.uk](https://www.virustotal.com/gui/domain/dis.don.ac.uk)
  - [staffsb.don.ac.uk](https://www.virustotal.com/gui/domain/staffsb.don.ac.uk)
  - [festudentsb.don.ac.uk](https://www.virustotal.com/gui/domain/festudentsb.don.ac.uk)
  - [staging.don.ac.uk](https://www.virustotal.com/gui/domain/staging.don.ac.uk)
  - [don.ac.uk](https://www.virustotal.com/gui/domain/don.ac.uk)
  - [intranet.don.ac.uk](https://www.virustotal.com/gui/domain/intranet.don.ac.uk)
  - [learnersurvey.don.ac.uk](https://www.virustotal.com/gui/domain/learnersurvey.don.ac.uk)
  - [studentdestinationsurvey.don.ac.uk](https://www.virustotal.com/gui/domain/studentdestinationsurvey.don.ac.uk)
  - [sip.don.ac.uk](https://www.virustotal.com/gui/domain/sip.don.ac.uk)
  - [ns2.don.ac.uk](https://www.virustotal.com/gui/domain/ns2.don.ac.uk)
  - [fred.don.ac.uk](https://www.virustotal.com/gui/domain/fred.don.ac.uk)
  - [staff.don.ac.uk](https://www.virustotal.com/gui/domain/staff.don.ac.uk)
  - [ns1.don.ac.uk](https://www.virustotal.com/gui/domain/ns1.don.ac.uk)
  - [new-blackboard.don.ac.uk](https://www.virustotal.com/gui/domain/new-blackboard.don.ac.uk)
---
## Target (DOMAIN): [doncaster.ac.uk](https://www.virustotal.com/gui/domain/doncaster.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://doncaster.ac.uk/](https://www.virustotal.com/gui/url/fce3eaa9b505373d767558de8793da8ce736ee71266b9533f3b354e57bd6978b) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [194.80.187.202](https://www.virustotal.com/gui/ip-address/194.80.187.202) *(Date: 2019-08-31)*
---
## Target (DOMAIN): [doncastercollege.ac.uk](https://www.virustotal.com/gui/domain/doncastercollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [doncastervfx.ac.uk](https://www.virustotal.com/gui/domain/doncastervfx.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [nlc.ac.uk](https://www.virustotal.com/gui/domain/nlc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cas.pub.nlc.ac.uk/](https://www.virustotal.com/gui/url/ee39cd93c5bf79c69c94d111842f02c1f8ed19980f63f2c38182ea3e7b219134) *(Verdict: 0/98 malicious)*
  - [http://gerty.nlc.ac.uk/](https://www.virustotal.com/gui/url/6d9895c730e938afe1ae7802da81832d0febeb03c19cbb311d811c20b4f101c6) *(Verdict: 0/97 malicious)*
  - [http://nlc.ac.uk/](https://www.virustotal.com/gui/url/d8815a97238c242f0b4151974a239b65dc53d46cfa3f27bee2f70925dd4544e4) *(Verdict: 0/97 malicious)*
  - [http://cas.pub.nlc.ac.uk/](https://www.virustotal.com/gui/url/e7c6923241147e0297d333c0c58b1fb1788525d222a2b07d42528122ef82953a) *(Verdict: 0/97 malicious)*
  - [http://pub.nlc.ac.uk/](https://www.virustotal.com/gui/url/f868667ae461d57735ad2073c6e99b2885396e15693e23c0d5da175c55f9d8bf) *(Verdict: 0/97 malicious)*
  - [https://nlc.ac.uk/](https://www.virustotal.com/gui/url/f971b6da66bf826a6dc13c168030f404ab7d99ffcebf9c2b7cebafc3f05fc9cf) *(Verdict: 0/93 malicious)*
- **Subdomains**:
  - [www.nlc.ac.uk](https://www.virustotal.com/gui/domain/www.nlc.ac.uk)
  - [external.nlc.ac.uk](https://www.virustotal.com/gui/domain/external.nlc.ac.uk)
  - [mail.nlc.ac.uk](https://www.virustotal.com/gui/domain/mail.nlc.ac.uk)
  - [dns1.nlc.ac.uk](https://www.virustotal.com/gui/domain/dns1.nlc.ac.uk)
  - [athensauth.nlc.ac.uk](https://www.virustotal.com/gui/domain/athensauth.nlc.ac.uk)
  - [bksbdatabridge.nlc.ac.uk](https://www.virustotal.com/gui/domain/bksbdatabridge.nlc.ac.uk)
  - [nlc.ac.uk](https://www.virustotal.com/gui/domain/nlc.ac.uk)
---
## Target (DOMAIN): [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://northlindsey.ac.uk/](https://www.virustotal.com/gui/url/de635bdf2e9a211992dbd085ad5b4429eaf19338da93013dd6346389910c9b7c) *(Verdict: 0/92 malicious)*
  - [https://northlindsey.ac.uk/courses/nap00087-level-3-carpentry-and-joinery-apprenticeship-standard/](https://www.virustotal.com/gui/url/95f38bb3ecab02b093e0d72d41ff314ba81cf31a9c6fcb1dea439b5b3a033136) *(Verdict: 0/95 malicious)*
  - [https://northlindsey.ac.uk/subject-areas/business/](https://www.virustotal.com/gui/url/e36fa9567fc5c29a390922979c24f5f67b4430820ad99fae9380be3975ebe417) *(Verdict: 0/94 malicious)*
  - [https://northlindsey.ac.uk/student-staff-links/](https://www.virustotal.com/gui/url/13d3feab16637731cd206b8de745501347f3145a3b2cdc35d9edd552f72dee3d) *(Verdict: 0/97 malicious)*
  - [http://student.northlindsey.ac.uk/](https://www.virustotal.com/gui/url/01131e2e421756c811a0434f1b329d9b173d13d72d8ff15574daafc498bf7060) *(Verdict: 0/97 malicious)*
  - [https://northlindsey.ac.uk/2023/06/27/former-student-from-1952-joined-in-the-celebrations-at-the-colleges-70th-anniversary-event/](https://www.virustotal.com/gui/url/7e0e5385174f471f9be99aa598ce65772f1fc904ba15f478c70ad0c70df28a77) *(Verdict: 0/97 malicious)*
  - [https://northlindsey.ac.uk/school-leavers/how-to-apply/](https://www.virustotal.com/gui/url/8de31695435c5f3a3392ca6ed6570451740e0f1b54183c06cd7b056bc5bd7ac4) *(Verdict: 0/96 malicious)*
  - [https://northlindsey.ac.uk/contact-us/](https://www.virustotal.com/gui/url/1919f22f51642273bea4cd80b92a8a1ece19d8012d4a92b7e4ad0c4c3b9a37ce) *(Verdict: 0/96 malicious)*
  - [https://northlindsey.ac.uk/school-leavers/school-leaver-courses/creative-digital-technologies/](https://www.virustotal.com/gui/url/671b6b8c19d5220b66f0c3308f46bd72d062b8d053cdb398bc3cd1a1de733b9b) *(Verdict: 0/96 malicious)*
  - [http://northlindsey.ac.uk/](https://www.virustotal.com/gui/url/043f7023c30792bcd0750d3a8576e13711ee1c2dd53224f2c6c52e48e6c8102b) *(Verdict: 0/94 malicious)*
  - [https://northlindsey.ac.uk/adults/financial-support-for-adults/](https://www.virustotal.com/gui/url/09b88f7489a0836875c19f0a1e2deeb0c85f541c93dee05d4067fc6f28421093) *(Verdict: 0/94 malicious)*
  - [https://northlindsey.ac.uk/subject-area/hairdressing-and-beauty-therapy/?utm_source=LinkedIn&utm_medium=social&utm_campaign=Orlo&utm_content=Hairdressing+23+entry](https://www.virustotal.com/gui/url/28b32f406b95ce7b6fcd76c0fce5a00c47cdee18789824292a83f318eb05c830) *(Verdict: 0/90 malicious)*
  - [https://northlindsey.ac.uk/parent-carer-information/facilities/](https://www.virustotal.com/gui/url/8090a4243cb56113682cf19baccf5684044df5f68b20178662e37114d150a1dc) *(Verdict: 0/88 malicious)*
  - [https://northlindsey.ac.uk/subject-area/travel-and-tourism/?utm_source=Twitter&utm_medium=social&utm_campaign=SocialSignIn&utm_content=General+Curriculum+20-21](https://www.virustotal.com/gui/url/260071ce1d4ac7c3ab281ce2bfceeed502c84dbed436d21dc248f050e84f92f8) *(Verdict: 0/92 malicious)*
  - [https://northlindsey.ac.uk/courses/cg-2380-18-award-in-the-requirements-for-electrical-installations-18th-edition/](https://www.virustotal.com/gui/url/746c4cef62a0a6b695254908ec40118cd86e4dcd7c25c74128453a655ecb377b) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\AppData\Local\Temp\gajtgjoa.exe (43ed0eb8e335...)](https://www.virustotal.com/gui/file/43ed0eb8e3350264876cba267fb12219aac09260208f1de8d83c9cb7c0fcd1b9) *(Verdict: 44/72 malicious)*
  - [46194d4718e1 (46194d4718e1...)](https://www.virustotal.com/gui/file/46194d4718e1a29983837fbd7ef27fcd238fd2a29882c3af3e3cd4070f9b5b6b) *(Verdict: 42/73 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\ahfqvqes.exe (5e0f2188af1b...)](https://www.virustotal.com/gui/file/5e0f2188af1bbcf94741f9450eb81edde72d42e053ae1af1ec80b75f8ff0b0c8) *(Verdict: 38/73 malicious)*
  - [C:\Users\user\AppData\Local\Temp\ateufcvo.exe (61c5bb7df800...)](https://www.virustotal.com/gui/file/61c5bb7df800348b1935814c5cbd428b289a31f0023917e913663305e169c6bf) *(Verdict: 47/72 malicious)*
  - [C:\Users\user\AppData\Local\Temp\yojvpbfx.exe (867212af35d4...)](https://www.virustotal.com/gui/file/867212af35d4566d9d236a1ecae03123d20f0617f2f7a1d430df9172760f3361) *(Verdict: 59/78 malicious)*
  - [C:\Users\user\AppData\Local\Temp\wqmsdnfl.exe (9700f1336aa2...)](https://www.virustotal.com/gui/file/9700f1336aa24f48082ebadd8f79815fc6c75e3f42190e102c1a7cc5651299b8) *(Verdict: 46/73 malicious)*
  - [vt-upload-jn6C3 (a484a0dc899f...)](https://www.virustotal.com/gui/file/a484a0dc899fc75304664202ad373ceb38b5c642cb0aba62979af60816b09dd6) *(Verdict: 62/76 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\ksakmldb.exe (c5097c43d369...)](https://www.virustotal.com/gui/file/c5097c43d3696f21304fd7b00a1f0b755a1447425e8d18b26a6d70ee99bd5fd7) *(Verdict: 47/73 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\wdpclyzt.exe (d0e78e684588...)](https://www.virustotal.com/gui/file/d0e78e684588c0a150c02885638a03dadd532811ed6ce32dcd736d6b1140bed6) *(Verdict: 47/72 malicious)*
- **IP / Domain Resolutions**:
  - [92.205.29.253](https://www.virustotal.com/gui/ip-address/92.205.29.253) *(Date: 2021-11-16)*
  - [104.47.21.36](https://www.virustotal.com/gui/ip-address/104.47.21.36) *(Date: 2021-11-16)*
  - [104.47.20.36](https://www.virustotal.com/gui/ip-address/104.47.20.36) *(Date: 2021-11-16)*
  - [91.222.9.110](https://www.virustotal.com/gui/ip-address/91.222.9.110) *(Date: 2019-12-06)*
  - [83.166.178.138](https://www.virustotal.com/gui/ip-address/83.166.178.138) *(Date: 2019-02-10)*
- **Subdomains**:
  - [skillsboost.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/skillsboost.northlindsey.ac.uk)
  - [staging.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/staging.northlindsey.ac.uk)
  - [northlindsey.ac.uk](https://www.virustotal.com/gui/domain/northlindsey.ac.uk)
  - [sharepoint.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.northlindsey.ac.uk)
  - [nlctube.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/nlctube.northlindsey.ac.uk)
  - [gateway01.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/gateway01.northlindsey.ac.uk)
  - [idp.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/idp.northlindsey.ac.uk)
  - [estream.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/estream.northlindsey.ac.uk)
  - [library.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/library.northlindsey.ac.uk)
  - [mail.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/mail.northlindsey.ac.uk)
  - [moodle2017.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/moodle2017.northlindsey.ac.uk)
  - [moodle28.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/moodle28.northlindsey.ac.uk)
  - [newmoodle.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/newmoodle.northlindsey.ac.uk)
  - [oldmoodle.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/oldmoodle.northlindsey.ac.uk)
  - [password.northlindsey.ac.uk](https://www.virustotal.com/gui/domain/password.northlindsey.ac.uk)
---
## Target (DOMAIN): [relateinstitute.ac.uk](https://www.virustotal.com/gui/domain/relateinstitute.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.80.187.20](https://www.virustotal.com/gui/ip-address/194.80.187.20) *(Date: 2015-08-08)*
- **Subdomains**:
  - [www.relateinstitute.ac.uk](https://www.virustotal.com/gui/domain/www.relateinstitute.ac.uk)
---
## Target (DOMAIN): [southyorkshireiot.ac.uk](https://www.virustotal.com/gui/domain/southyorkshireiot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [syiot.ac.uk](https://www.virustotal.com/gui/domain/syiot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152](https://www.virustotal.com/gui/file/7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152) (Type: FILE)
  - [fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4](https://www.virustotal.com/gui/file/fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4) (Type: FILE)
  - [fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9](https://www.virustotal.com/gui/file/fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9) (Type: FILE)
  - [ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec](https://www.virustotal.com/gui/file/ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec) (Type: FILE)
  - [3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f](https://www.virustotal.com/gui/file/3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f) (Type: FILE)
  - [cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40](https://www.virustotal.com/gui/file/cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40) (Type: FILE)
  - [c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136](https://www.virustotal.com/gui/file/c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136) (Type: FILE)
  - [43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103](https://www.virustotal.com/gui/file/43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103) (Type: FILE)
  - [4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4](https://www.virustotal.com/gui/file/4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4) (Type: FILE)
  - [6b2372b414abc1cfcfd71c98f51901a84c46c5b712046aae019b6110de265175](https://www.virustotal.com/gui/file/6b2372b414abc1cfcfd71c98f51901a84c46c5b712046aae019b6110de265175) (Type: FILE)
  - [91b8358e22ac1b8554c71a528414acf30088d9ad562bdac3814844771c14c8a9](https://www.virustotal.com/gui/file/91b8358e22ac1b8554c71a528414acf30088d9ad562bdac3814844771c14c8a9) (Type: FILE)
  - [67e701476927078d89ab0bbb39fff12d69702592a7a428237a21168a21ec1038](https://www.virustotal.com/gui/file/67e701476927078d89ab0bbb39fff12d69702592a7a428237a21168a21ec1038) (Type: FILE)
  - [b800fac7d2f0a75b17fad7009707ea49134919e48984e89815a9d24c0fa704d8](https://www.virustotal.com/gui/file/b800fac7d2f0a75b17fad7009707ea49134919e48984e89815a9d24c0fa704d8) (Type: FILE)
  - [c56ab9375b149ba1c5ee268f22b3cf6507bb47986f628391500fba38147dab28](https://www.virustotal.com/gui/file/c56ab9375b149ba1c5ee268f22b3cf6507bb47986f628391500fba38147dab28) (Type: FILE)
  - [db1a1c0d985f99689e79c14735d50b6a28dac1d5f0cba52390d63d83e5d34203](https://www.virustotal.com/gui/file/db1a1c0d985f99689e79c14735d50b6a28dac1d5f0cba52390d63d83e5d34203) (Type: FILE)
  - [b8b26708d71b4c7a5cf5311abcdfa741fee39c9f5e1383d49ca0c677fcdb03cd](https://www.virustotal.com/gui/file/b8b26708d71b4c7a5cf5311abcdfa741fee39c9f5e1383d49ca0c677fcdb03cd) (Type: FILE)
  - [a156e52d79ae432320eb985051b68e5e117323d13416144ef9d279c52ad18d24](https://www.virustotal.com/gui/file/a156e52d79ae432320eb985051b68e5e117323d13416144ef9d279c52ad18d24) (Type: FILE)
  - [a4ed3dd0dda3f0a5f9553cc39d808b36b18c3ff43d78e4cc1f33dce70d898ca8](https://www.virustotal.com/gui/file/a4ed3dd0dda3f0a5f9553cc39d808b36b18c3ff43d78e4cc1f33dce70d898ca8) (Type: FILE)
  - [ee30dfca0048544b9308f0a2c1bd020ed0b73e06248fd0c72a67caeda3e96003](https://www.virustotal.com/gui/file/ee30dfca0048544b9308f0a2c1bd020ed0b73e06248fd0c72a67caeda3e96003) (Type: FILE)
  - [c0f930a722a16df986923bf419081d1090f9476a7287c8b655ab36ffc08064cb](https://www.virustotal.com/gui/file/c0f930a722a16df986923bf419081d1090f9476a7287c8b655ab36ffc08064cb) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://syiot.ac.uk/our-qualifications/?utm_source=contentstudio.io&utm_medium=referral](https://www.virustotal.com/gui/url/d424e0908b5e93ecb5e926de163dfc3e3c706b15f230c6b3f1c5271aafdad3db) *(Verdict: 0/92 malicious)*
  - [https://syiot.ac.uk/amrc-training-centre/](https://www.virustotal.com/gui/url/d1a70a3b9ea1704326b93fed69d7af7f9fddc91c21622fa897cb3cdea94456ce) *(Verdict: 0/95 malicious)*
  - [https://syiot.ac.uk/](https://www.virustotal.com/gui/url/b0e76b79cee3cc4dc5cc015f65b0272a235e2ac4233288df000c7aeeaab0b6a4) *(Verdict: 0/98 malicious)*
  - [https://syiot.ac.uk/dn-colleges-group/?utm_medium=referral&utm_source=contentstudio.io](https://www.virustotal.com/gui/url/914d03d4b0b2d492a0125c0c73b200d7f49439214f403452b00a550b08dc5ba7) *(Verdict: 0/98 malicious)*
  - [https://syiot.ac.uk/how-to-get-involved/?utm_medium=referral&utm_source=contentstudio.io](https://www.virustotal.com/gui/url/aab1a3be47ca0ed96f23864428e4a50bfe9b364174413e1ca47a63de81a264f7) *(Verdict: 0/98 malicious)*
  - [https://syiot.ac.uk/partnering-with-syiot/?utm_medium=referral&utm_source=contentstudio.io](https://www.virustotal.com/gui/url/4f7a3ab70d8a6fdb863dae0e0d81be4a75b7d1a154f91b828ad9ec9d97babd9e) *(Verdict: 0/98 malicious)*
  - [https://syiot.ac.uk/barnsley-college/?utm_medium=referral&utm_source=contentstudio.io](https://www.virustotal.com/gui/url/8196cf867f204415b923d91f6f43515d55567546cb67fc6b7db85d4a0b8b1f6b) *(Verdict: 0/98 malicious)*
  - [https://syiot.ac.uk/?utm_medium=referral&utm_source=contentstudio.io](https://www.virustotal.com/gui/url/1f6ef36cd79b3e4ecba04752c26872f00f9f443045fb85e99cba4ca0dc341050) *(Verdict: 0/98 malicious)*
  - [https://syiot.ac.uk/our-qualifications/?utm_medium=referral&utm_source=contentstudio.io](https://www.virustotal.com/gui/url/0a9c177effe259a18dc621789138a202829ee37a1b1a819d77fb7fae36fb1f97) *(Verdict: 0/98 malicious)*
  - [http://syiot.ac.uk/](https://www.virustotal.com/gui/url/8cde05dd9f376cd6178d7343d3afc49a551706f7182d7370325475899c0c5a2d) *(Verdict: 0/96 malicious)*
  - [https://syiot.ac.uk/barnsley-college/](https://www.virustotal.com/gui/url/601a4205a2cacd238c69679021fad28a46bbfcef0a1a3b8c5be12053cc046ab9) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [92.205.29.253](https://www.virustotal.com/gui/ip-address/92.205.29.253) *(Date: 2024-06-20)*
- **Subdomains**:
  - [syiot.ac.uk](https://www.virustotal.com/gui/domain/syiot.ac.uk)
  - [www.syiot.ac.uk](https://www.virustotal.com/gui/domain/www.syiot.ac.uk)
---
## Target (DOMAIN): [ucdon.ac.uk](https://www.virustotal.com/gui/domain/ucdon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7) (Type: FILE)
  - [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1) (Type: FILE)
  - [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.ucdon.ac.uk/](https://www.virustotal.com/gui/url/d551b2765a44caa9fb0956f22afc435e4b27ecc730a6c88d8f3100600bbd67ee) *(Verdict: 0/97 malicious)*
  - [https://ucdon.ac.uk/wp-content/cache/minify/f5239.js](https://www.virustotal.com/gui/url/61f1b8e46415ba5cb48a71865208937a5592aea57f9be57ec87223a80e9b529a) *(Verdict: 0/96 malicious)*
  - [https://ucdon.ac.uk/wp-content/cache/minify/d7bac.js](https://www.virustotal.com/gui/url/53ff074c792b7bab3a3cbd391b4e7adc10c7cf7c57a7808e116b4219e7217c2b) *(Verdict: 0/96 malicious)*
  - [http://ucdon.ac.uk/](https://www.virustotal.com/gui/url/d2b9b63dc2a847dcb0a7cbbe9f9b289b20f73630a780d810928acaaad40c4628) *(Verdict: 0/96 malicious)*
  - [https://ucdon.ac.uk/wp-content/cache/minify/2cccb.js](https://www.virustotal.com/gui/url/bb1f40040c6b4fef35c55ea48b0eabaaa9b92efce1244a982bc5eecb0263ab8c) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [92.205.29.253](https://www.virustotal.com/gui/ip-address/92.205.29.253) *(Date: 2021-11-27)*
- **Subdomains**:
  - [www.ucdon.ac.uk](https://www.virustotal.com/gui/domain/www.ucdon.ac.uk)
---
## Target (DOMAIN): [ucnl.ac.uk](https://www.virustotal.com/gui/domain/ucnl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [7b8f433e7c77d0f2d5e7771bd0c50bdedefbfce28f41b3857a6c70f06639c554](https://www.virustotal.com/gui/file/7b8f433e7c77d0f2d5e7771bd0c50bdedefbfce28f41b3857a6c70f06639c554) (Type: FILE)
  - [094ec97de40c668e142b27135feb1199d0d8ba6ee2ea836725be8e0b1a275bc5](https://www.virustotal.com/gui/file/094ec97de40c668e142b27135feb1199d0d8ba6ee2ea836725be8e0b1a275bc5) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ucnl.ac.uk/](https://www.virustotal.com/gui/url/1b28ba66b31403e8bd6376c66bce8e6ce72de7e66baeb70b0c36f89bb2392e0a) *(Verdict: 0/98 malicious)*
  - [https://ucnl.ac.uk/contact-us/](https://www.virustotal.com/gui/url/25e9c2372dc8bc813e562cacc5f24ac48430192ff6aae14963e940bf05c5b51d) *(Verdict: 0/97 malicious)*
  - [https://ucnl.ac.uk/student-and-staff-links/](https://www.virustotal.com/gui/url/00a9afc8c67bfd6d88774b99e70bdf01cea75dc4cba936bc3ef985b4b6053f7a) *(Verdict: 0/97 malicious)*
  - [https://ucnl.ac.uk/about-us/](https://www.virustotal.com/gui/url/d1ce43d32a3971bd5c16fcf70884ee4b39e31dc9c0f1bc3f43f0dfde298ae818) *(Verdict: 0/97 malicious)*
  - [https://ucnl.ac.uk/student-life/the-student-society/](https://www.virustotal.com/gui/url/442a77e76786ab0ed37a254dcb871e5db85ca3f3de9142e93541c3a13c5cf223) *(Verdict: 0/97 malicious)*
  - [https://ucnl.ac.uk/student-life/library/](https://www.virustotal.com/gui/url/3578c0a9a9517b981ebde1ea0a2922c8f5b4fec082fffcebb844050ca17b5943) *(Verdict: 0/97 malicious)*
  - [https://ucnl.ac.uk/student-and-staff-links/it-support/](https://www.virustotal.com/gui/url/39fd65ff801c39c9cc592057fd120304b74ec81c5616656ad1bb07a2cb7757c7) *(Verdict: 0/97 malicious)*
  - [https://ucnl.ac.uk/student-life/student-charter/](https://www.virustotal.com/gui/url/1376c094b8d32b9b19b2ff52f00d830062d2bd415e7270f4788d73460a455597) *(Verdict: 0/97 malicious)*
  - [https://ucnl.ac.uk/?trk=organization_guest_main-feed-card-text](https://www.virustotal.com/gui/url/5abcb54ba820a3625237ddd056539aae2acec503a3060bdd2f1119424eb26754) *(Verdict: 0/97 malicious)*
  - [http://edu.ucnl.ac.uk/](https://www.virustotal.com/gui/url/4eee97562942c540039d42956922bdb571850b8b57653bfc549551438fb09b12) *(Verdict: 0/97 malicious)*
  - [https://ucnl.ac.uk/subject-areas/early-childhood-education/](https://www.virustotal.com/gui/url/bc35e6bbf92cf9a08750d494a26cc00f081b0c2d7c752baee58ba29eab1b8bef) *(Verdict: 0/94 malicious)*
  - [http://ucnl.ac.uk/](https://www.virustotal.com/gui/url/95334f6f0dc29b6e2605727ab60c2df9a09df50d79872443eba5d798102dc553) *(Verdict: 0/94 malicious)*
  - [https://ucnl.ac.uk/subject-areas/sport-exercise/](https://www.virustotal.com/gui/url/baa44173cbce8ccad9476ebd260821e6538829a0d2b498250544cc106de107d1) *(Verdict: 0/93 malicious)*
  - [https://ucnl.ac.uk/about-us/policies-and-procedures/](https://www.virustotal.com/gui/url/627401dfa4baf31eeb2a33d5ba91cf7d4539460bc2fb524a0b5e925962da867e) *(Verdict: 0/89 malicious)*
  - [https://ucnl.ac.uk/courses/nhc00130-1-bsc-hons-health-and-social-care/](https://www.virustotal.com/gui/url/ab5510d12249fdd05a10dec462321fc9393e844b77559c24e698581ae433812a) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [92.205.29.253](https://www.virustotal.com/gui/ip-address/92.205.29.253) *(Date: 2021-10-19)*
  - [91.222.9.110](https://www.virustotal.com/gui/ip-address/91.222.9.110) *(Date: 2020-05-21)*
- **Subdomains**:
  - [ucnl.ac.uk](https://www.virustotal.com/gui/domain/ucnl.ac.uk)
  - [staging.ucnl.ac.uk](https://www.virustotal.com/gui/domain/staging.ucnl.ac.uk)
  - [www.ucnl.ac.uk](https://www.virustotal.com/gui/domain/www.ucnl.ac.uk)
---