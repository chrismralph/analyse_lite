# GTI Analysis Report
Generated on: 2026-07-31 13:41:23


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

This Executive Risk Report provides a strategic and technical assessment based on aggregated threat intelligence data focusing on academic infrastructure affiliated with the University of Central Lancashire and associated educational entities. 

The primary domain targets—including [central-lancashire.ac.uk](https://www.virustotal.com/gui/domain/central-lancashire.ac.uk), [educatepreston.ac.uk](https://www.virustotal.com/gui/domain/educatepreston.ac.uk), [healthyuniversities.ac.uk](https://www.virustotal.com/gui/domain/healthyuniversities.ac.uk), [lancashire.ac.uk](https://www.virustotal.com/gui/domain/lancashire.ac.uk), [lancs-cumbrianti.ac.uk](https://www.virustotal.com/gui/domain/lancs-cumbrianti.ac.uk), [lcaeducation.ac.uk](https://www.virustotal.com/gui/domain/lcaeducation.ac.uk), [uclan.ac.uk](https://www.virustotal.com/gui/domain/uclan.ac.uk), [uclanresearch.ac.uk](https://www.virustotal.com/gui/domain/uclanresearch.ac.uk), [unioflancashire.ac.uk](https://www.virustotal.com/gui/domain/unioflancashire.ac.uk), and [workingtogethernorthwest.ac.uk](https://www.virustotal.com/gui/domain/workingtogethernorthwest.ac.uk)—currently maintain an **UNDETECTED** assessment verdict with zero vendor flags (0/91 security vendors).

However, significant risk is identified within communicating infrastructure. Specifically, the domain [uclan.ac.uk](https://www.virustotal.com/gui/domain/uclan.ac.uk) is linked directly to **15 communicating malicious files** with extreme vendor detection rates ranging from 54/75 up to 63/76. Operational trends reveal malware execution vectors abusing system locations (e.g., `C:\Windows\java.exe`), temporary user directories (`%TEMP%`), script-based execution (`.bat`), legacy screensaver/program formats (`.scr`, `.pif`), and generic virus payloads.

---

## II. Threat Actors and Campaigns

Based strictly on the provided threat intelligence dataset:

* **Explicit Attribution**: No specific named Threat Actors or explicit Campaign names are assigned within the source dataset.
* **Operational Pattern Analysis**: Although unnamed, the tactical footprint across the 15 communicating malicious payloads interacting with [uclan.ac.uk](https://www.virustotal.com/gui/domain/uclan.ac.uk) demonstrates a consistent pattern:
  * **System Binary Masquerading**: Multiple samples specifically target or impersonate Java executable paths at `C:\Windows\java.exe`.
  * **Staging in Temporary Paths**: Payloads frequently drop and execute out of user temp directories (`AppData\Local\Temp`), utilizing randomized folder structures (e.g., `cypu1w3f.ph4`, `wckrypkw.nje`) and temporary file extensions (`.tmp`).
  * **Obfuscated / Legacy File Extensions**: Misuse of `.scr` (screensaver), `.pif` (program information file), and `.bat` (batch script) extensions to bypass endpoint execution filters.

---

## III. Actionable Summary

### Key Remediation Steps (Prioritized)

1. **Endpoint Isolation & Threat Hunting**:
   * Hunt for process execution targeting the path `C:\Windows\java.exe` (legitimate Java installations typically reside under `C:\Program Files\Java\`).
   * Audit and purge unauthorized executable files (`.scr`, `.pif`, `.bat`, `.tmp`, `.exe`) residing inside `%USERPROFILE%\AppData\Local\Temp\`.
2. **Network Perimeter & DNS Controls**:
   * Block outbound network requests connecting to identified IP resolutions linked to communicating infrastructure.
   * Enforce strict inspection on email attachments delivering `.scr`, `.pif`, or `.bat` extensions.
3. **Deploy YARA Detections**: Ingest the rules provided below into Endpoint Detection and Response (EDR) or Security Information and Event Management (SIEM) systems.

---

### Draft YARA Rules

```yara
rule Detect_Malicious_Windows_Java_Path {
    meta:
        description = "Detects suspicious execution paths mimicking Java binaries in C:\\Windows"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $path1 = "C:\\Windows\\java.exe" ascii wide nocase
    condition:
        $path1
}

rule Detect_Suspicious_Temp_Executables {
    meta:
        description = "Detects executable payload extensions (.scr, .pif, .bat) dropped in Temp directories"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Critical"
    strings:
        $temp_path = "AppData\\Local\\Temp\\" ascii wide nocase
        $ext_scr = ".scr" ascii wide nocase
        $ext_pif = ".pif" ascii wide nocase
        $ext_bat = ".bat" ascii wide nocase
    condition:
        $temp_path and (any of ($ext_scr, $ext_pif, $ext_bat))
}
```

---

### Network Blocklist Candidates

#### Malicious & Associated IP Addresses
* [45.77.57.135](https://www.virustotal.com/gui/ip-address/45.77.57.135)
* [35.214.37.40](https://www.virustotal.com/gui/ip-address/35.214.37.40)
* [77.104.140.133](https://www.virustotal.com/gui/ip-address/77.104.140.133)
* [77.104.180.235](https://www.virustotal.com/gui/ip-address/77.104.180.235)
* [64.239.109.1](https://www.virustotal.com/gui/ip-address/64.239.109.1)
* [185.18.139.40](https://www.virustotal.com/gui/ip-address/185.18.139.40)
* [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21)
* [52.142.146.75](https://www.virustotal.com/gui/ip-address/52.142.146.75)
* [51.137.130.178](https://www.virustotal.com/gui/ip-address/51.137.130.178)
* [193.61.249.38](https://www.virustotal.com/gui/ip-address/193.61.249.38)
* [193.61.255.213](https://www.virustotal.com/gui/ip-address/193.61.255.213)

#### Domains Under Analysis
* [central-lancashire.ac.uk](https://www.virustotal.com/gui/domain/central-lancashire.ac.uk)
* [educatepreston.ac.uk](https://www.virustotal.com/gui/domain/educatepreston.ac.uk)
* [healthyuniversities.ac.uk](https://www.virustotal.com/gui/domain/healthyuniversities.ac.uk)
* [lancashire.ac.uk](https://www.virustotal.com/gui/domain/lancashire.ac.uk)
* [lancs-cumbrianti.ac.uk](https://www.virustotal.com/gui/domain/lancs-cumbrianti.ac.uk)
* [lcaeducation.ac.uk](https://www.virustotal.com/gui/domain/lcaeducation.ac.uk)
* [uclan.ac.uk](https://www.virustotal.com/gui/domain/uclan.ac.uk)
* [uclanresearch.ac.uk](https://www.virustotal.com/gui/domain/uclanresearch.ac.uk)
* [unioflancashire.ac.uk](https://www.virustotal.com/gui/domain/unioflancashire.ac.uk)
* [workingtogethernorthwest.ac.uk](https://www.virustotal.com/gui/domain/workingtogethernorthwest.ac.uk)

---

## IV. Key Threats Identified

The dataset reveals 15 high-confidence malicious files communicating directly with [uclan.ac.uk](https://www.virustotal.com/gui/domain/uclan.ac.uk). These are categorized below by vendor detection severity.

### 1. Critical Severity Threats (≥60 Security Vendor Detections)

* [02fddd1104f7 (02fddd1104f7...)](https://www.virustotal.com/gui/file/02fddd1104f713a8ff3f9b57b0dc56f8020257c9d989b9835941ae4e169f9c55)
  * **Verdict**: 63/76 Malicious
  * **Context**: Unnamed standalone binary file actively communicating with target infrastructure.
* [C:\Users\user\AppData\Local\Temp\tmp8A1D.tmp (08f480daa971...)](https://www.virustotal.com/gui/file/08f480daa971c2b226d4af12346e4ab0684eb402f5d426adb7a574956ff467af)
  * **Verdict**: 63/76 Malicious
  * **Context**: Temporary executable payload dropped in local user `Temp` directory.
* [message.bat (0c4cb0cecff3...)](https://www.virustotal.com/gui/file/0c4cb0cecff3879fdd014ec2bb5a8967c1f81f24936e6bd9a1544d2e0ba0e98e)
  * **Verdict**: 63/76 Malicious
  * **Context**: Malicious Windows batch file used for command execution or loader activity.
* [C:\Windows\java.exe (00b5e99a6cd2...)](https://www.virustotal.com/gui/file/00b5e99a6cd231c738c041707027f5ee3fe820929dbbfb392c1c9ec251a4e699)
  * **Verdict**: 62/76 Malicious
  * **Context**: Rogue executable masquerading as `java.exe` placed in `C:\Windows\`.
* [C:\Users\user\AppData\Local\Temp\cypu1w3f.ph4\letter.scr (01e1d0464ef1...)](https://www.virustotal.com/gui/file/01e1d0464ef1a2eb8ec570503a5b659aebbda1cbd860ab67f4019bc3e832624a)
  * **Verdict**: 62/76 Malicious
  * **Context**: Executable screensaver (`.scr`) staged inside a custom nested temporary directory structure.
* [C:\Users\user\AppData\Local\Temp\wckrypkw.nje\AAVHHY.PIF (04f26f14a8be...)](https://www.virustotal.com/gui/file/04f26f14a8befb572ed0eb1fc79f1d093e6f45dce4a5bd37f23cd16924840041)
  * **Verdict**: 62/76 Malicious
  * **Context**: Program Information File (`.pif`) payload staged within local user temporary directories.
* [C:\Windows\java.exe (06f75f5b9b3d...)](https://www.virustotal.com/gui/file/06f75f5b9b3d5d40738aa723d82dd907d1e8f93172ceb08798e0fe2e4133692c)
  * **Verdict**: 62/77 Malicious
  * **Context**: Secondary rogue `java.exe` executable variant targeting `C:\Windows\`.
* [C:\Users\user\AppData\Local\Temp\tmpBD80.tmp (0c1f734e3eac...)](https://www.virustotal.com/gui/file/0c1f734e3eac78909ddeeecc88f241d55ef62e8133d04ace05b53be0d2faeb45)
  * **Verdict**: 62/76 Malicious
  * **Context**: Temporary payload dropped during stage execution.
* [b85dd9e105413f19c49b1806b813351c.virus (0e5f8a13bade...)](https://www.virustotal.com/gui/file/0e5f8a13bade5355ead80cd07b0256467721cfd7e595540565676daf43adc904)
  * **Verdict**: 62/75 Malicious
  * **Context**: Known virus binary communicating with target domain services.
* [urpq.scr (04a04d15dc61...)](https://www.virustotal.com/gui/file/04a04d15dc618b331bd1ece8d26eb75018ab435c3487c76d037813af1000bb0c)
  * **Verdict**: 61/76 Malicious
  * **Context**: Malicious screensaver executable format.
* [0c0193d4ce96 (0c0193d4ce96...)](https://www.virustotal.com/gui/file/0c0193d4ce96e6fcc26a5db546d6b03947ac6e38521b81dab5d42bb543358089)
  * **Verdict**: 61/76 Malicious
  * **Context**: Malicious binary associated with communications to [uclan.ac.uk](https://www.virustotal.com/gui/domain/uclan.ac.uk).

### 2. High Severity Threats (50–59 Security Vendor Detections)

* [C:\Windows\java.exe (0e04e19fbd43...)](https://www.virustotal.com/gui/file/0e04e19fbd438583a974f6ceb0535e65b13b7455d52f356ab4914bc0b28b087a)
  * **Verdict**: 59/76 Malicious
  * **Context**: Rogue system binary variant spoofing `java.exe`.
* [C:\Windows\java.exe (046ba9ced763...)](https://www.virustotal.com/gui/file/046ba9ced7634a9560d94a4ec4fcf97b3016f9596e3cfb0d0d58e3206bebb1de)
  * **Verdict**: 58/74 Malicious
  * **Context**: Additional masquerading `java.exe` binary located in standard system directory.
* [c8e7891d2b099a440796fb2ed38bbee1.virus (02bb38fbb085...)](https://www.virustotal.com/gui/file/02bb38fbb08532619a40760994e6706596fa2ed7dbb9540d8236065b7103313f)
  * **Verdict**: 57/76 Malicious
  * **Context**: Identified virus sample communicating with target domain infrastructure.
* [2dd036d6750fa66cce144721cbc4cd56.virus (04970cc7321d...)](https://www.virustotal.com/gui/file/04970cc7321db627ea85720a7228b8b1e20675fecab112d711980793cb5658b5)
  * **Verdict**: 54/75 Malicious
  * **Context**: Malicious file associated with communicating infrastructure.

---

## V. Undetected/Benign Observations

Analysis of associated URLs and communicating files revealed items assessed as benign or undetected by security vendors:

1. **Communicating Files (Benign / Undetected)**:
   * [design and operation of sustainable system .pdf (14270fdc80bc...)](https://www.virustotal.com/gui/file/14270fdc80bc7750dbe87a1afd4aa3e52a85580c90a38dcdcded0d9ce8ec54f7): Rated **0/75 malicious**. This file is a document linked to [central-lancashire.ac.uk](https://www.virustotal.com/gui/domain/central-lancashire.ac.uk) representing standard benign academic content.
   * [message (6).eml (d82e4622a773...)](https://www.virustotal.com/gui/file/d82e4622a773ea26ec93b2e555f30834504c650843327175b9147eacfe35282e): Rated **0/77 malicious**. Email file associated with [lancashire.ac.uk](https://www.virustotal.com/gui/domain/lancashire.ac.uk) showing no security vendor detections.

2. **Target Web Endpoints & URLs**:
   * Multiple standard institutional web portals were evaluated and found clean (0/90+ detection rates), including:
     * [http://central-lancashire.ac.uk/](https://www.virustotal.com/gui/url/deb722d4ad59bb0a2e6ee8d056340d420b483828bcc6f9582a4a9497e1d1f1f6) (0/71)
     * [http://educatepreston.ac.uk/](https://www.virustotal.com/gui/url/06650960149614b6feeda8411f5fd8513c0cc48d1c6dbaac716fb927c6878202) (0/97)
     * [https://healthyuniversities.ac.uk/](https://www.virustotal.com/gui/url/b4e023c6b3e45f3ffe8df708f10baf0a0d66e149bf65d98e02871d9274f84428) (0/92)
     * [https://www.lancashire.ac.uk/](https://www.virustotal.com/gui/url/4479ae8940ff7752ea453d8a9c12471810a0bfb811e19abb00258e3b26911b3b) (0/92)
     * [https://www.lcaeducation.ac.uk/](https://www.virustotal.com/gui/url/8116ae2cdb91c63fc6f28c02a2cbe0fc53988113ec500814c6d3f3a1ae54f7b7) (0/98)
     * [https://uclan.ac.uk/](https://www.virustotal.com/gui/url/a53cc106367bb155ac181a8083652626195e83cd72ec6e2db7e09889529e5ced) (0/92)
     * [http://unioflancashire.ac.uk/](https://www.virustotal.com/gui/url/5215e66ace9327486b2db53ed2620d5d1488da3c6682c06d56fc6949512853e6) (0/96)

While the organizational domains themselves are not flagged as directly hostiles, host communication with [uclan.ac.uk](https://www.virustotal.com/gui/domain/uclan.ac.uk) by high-severity malware highlights the necessity of monitoring end-user devices interacting with these networks.

---

## Target (DOMAIN): [central-lancashire.ac.uk](https://www.virustotal.com/gui/domain/central-lancashire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://central-lancashire.ac.uk/](https://www.virustotal.com/gui/url/deb722d4ad59bb0a2e6ee8d056340d420b483828bcc6f9582a4a9497e1d1f1f6) *(Verdict: 0/71 malicious)*
- **Communicating Malicious Files**:
  - [design and operation of sustainable system .pdf (14270fdc80bc...)](https://www.virustotal.com/gui/file/14270fdc80bc7750dbe87a1afd4aa3e52a85580c90a38dcdcded0d9ce8ec54f7) *(Verdict: 0/75 malicious)*
- **Subdomains**:
  - [autodiscover.central-lancashire.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.central-lancashire.ac.uk)
  - [sip.central-lancashire.ac.uk](https://www.virustotal.com/gui/domain/sip.central-lancashire.ac.uk)
  - [mail.central-lancashire.ac.uk](https://www.virustotal.com/gui/domain/mail.central-lancashire.ac.uk)
  - [smtp.central-lancashire.ac.uk](https://www.virustotal.com/gui/domain/smtp.central-lancashire.ac.uk)
  - [lyncdiscover.central-lancashire.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.central-lancashire.ac.uk)
  - [bi.central-lancashire.ac.uk](https://www.virustotal.com/gui/domain/bi.central-lancashire.ac.uk)
  - [cypruslists.central-lancashire.ac.uk](https://www.virustotal.com/gui/domain/cypruslists.central-lancashire.ac.uk)
  - [fs.central-lancashire.ac.uk](https://www.virustotal.com/gui/domain/fs.central-lancashire.ac.uk)
  - [scans.central-lancashire.ac.uk](https://www.virustotal.com/gui/domain/scans.central-lancashire.ac.uk)
  - [webdav.central-lancashire.ac.uk](https://www.virustotal.com/gui/domain/webdav.central-lancashire.ac.uk)
  - [readinglists.central-lancashire.ac.uk](https://www.virustotal.com/gui/domain/readinglists.central-lancashire.ac.uk)
---
## Target (DOMAIN): [educatepreston.ac.uk](https://www.virustotal.com/gui/domain/educatepreston.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://educatepreston.ac.uk/](https://www.virustotal.com/gui/url/06650960149614b6feeda8411f5fd8513c0cc48d1c6dbaac716fb927c6878202) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [45.77.57.135](https://www.virustotal.com/gui/ip-address/45.77.57.135) *(Date: 2025-03-18)*
- **Subdomains**:
  - [www.educatepreston.ac.uk](https://www.virustotal.com/gui/domain/www.educatepreston.ac.uk)
---
## Target (DOMAIN): [healthyuniversities.ac.uk](https://www.virustotal.com/gui/domain/healthyuniversities.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://healthyuniversities.ac.uk/](https://www.virustotal.com/gui/url/b4e023c6b3e45f3ffe8df708f10baf0a0d66e149bf65d98e02871d9274f84428) *(Verdict: 0/92 malicious)*
  - [https://healthyuniversities.ac.uk/wp-content/uploads/2016/10/HU-Final_Report-FINAL_v21.pdf](https://www.virustotal.com/gui/url/b879782c71d1a92e21cec0dd91c3cfb8216fc367a2eb2bbc0cc5590a8a3f59ca) *(Verdict: 0/95 malicious)*
  - [http://healthyuniversities.ac.uk/](https://www.virustotal.com/gui/url/1d000cd06929bef847e2fc3e5b3c965039f5ff438fd0831792d702c9eb65a475) *(Verdict: 0/92 malicious)*
  - [https://healthyuniversities.ac.uk/guidance_packages/leading-and-developing-the-whole-system-healthy-universities-approach/](https://www.virustotal.com/gui/url/2981e90b1f56dcde53dc3da500e0131928bd45a0d025748bb6c06bb6c88ccc21) *(Verdict: 0/97 malicious)*
  - [https://healthyuniversities.ac.uk/placemarks/university-of-chester/](https://www.virustotal.com/gui/url/11edaf67ce311d2d54e6a9614ca0e0c91c2fd5f261812240078d453651344634) *(Verdict: 0/96 malicious)*
  - [https://healthyuniversities.ac.uk/wp-content/uploads/2019/05/HEPI-Pressure-Vessels-Occasional-Paper-20.pdf](https://www.virustotal.com/gui/url/b0557f7f120ae0e295651aee81e768e565fb76fa05daee415b334af3105b382c) *(Verdict: 0/96 malicious)*
  - [https://healthyuniversities.ac.uk/wp-content/uploads/2019/11/Hughes.pdf](https://www.virustotal.com/gui/url/e58bda210eb4d2025300ab07bd752e87e77186a8646a14bcdf39e35b640a8caf) *(Verdict: 0/95 malicious)*
  - [http://healthyuniversities.ac.uk/uploads/fck/Why%20evaluate.jpg](https://www.virustotal.com/gui/url/16a90d5502dbc5de2a7d4b39fcaef548fe2cdd78e507a085dc1072e02fb4e342) *(Verdict: 0/91 malicious)*
  - [https://healthyuniversities.ac.uk/research-development-evaluation/evaluating-healthy-universities/](https://www.virustotal.com/gui/url/b6d4369bba87eea1f6f75ed8506c90158863d15e5ac70cda315ce90f6ab7c41e) *(Verdict: 0/91 malicious)*
  - [https://healthyuniversities.ac.uk/healthy-universities/what-is-a-healthy-university/](https://www.virustotal.com/gui/url/bb449c4d129b831fd2ce4e822ebf453c323551a9094d3a18e0a1a34206d4929e) *(Verdict: 0/91 malicious)*
  - [https://healthyuniversities.ac.uk/assessment/login.php](https://www.virustotal.com/gui/url/d46163dadba03506c933c1d120f85f14c061faf694a471ebc60957ace5bb87c4) *(Verdict: 0/90 malicious)*
  - [https://healthyuniversities.ac.uk/toolkit/uploads/files/developing_an_holistic_and_joined_up_approach_to_mental_wellbeing.pdf](https://www.virustotal.com/gui/url/5fdf03151ef9704817994a2c46e5b78fe67b54ec39bb2d9649c6342ccac6dc8f) *(Verdict: 0/90 malicious)*
  - [https://healthyuniversities.ac.uk/toolkit/case-studies.php?s=189%00](https://www.virustotal.com/gui/url/6dda6cd9416e6094496578982e6bcf6f85d938d1e0f0417529083eff3c397113) *(Verdict: 0/90 malicious)*
  - [https://healthyuniversities.ac.uk/toolkit-and-resources/self-review-tool/](https://www.virustotal.com/gui/url/6875bf6367f1e5da0822533a9fe526ae2ba121d4e5e65adc4e08c436c53521ac) *(Verdict: 0/89 malicious)*
  - [https://healthyuniversities.ac.uk/guidance_packages/developing-an-holistic-and-joined-up-approach-to-mental-wellbeing/](https://www.virustotal.com/gui/url/2136744827e64f71149ef4a2b5918c0c0d6d9b15aaeb8955f0a3b499c614243b) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.37.40](https://www.virustotal.com/gui/ip-address/35.214.37.40) *(Date: 2020-06-19)*
  - [77.104.140.133](https://www.virustotal.com/gui/ip-address/77.104.140.133) *(Date: 2019-11-29)*
  - [77.104.180.235](https://www.virustotal.com/gui/ip-address/77.104.180.235) *(Date: 2019-01-19)*
- **Subdomains**:
  - [healthyuniversities.ac.uk](https://www.virustotal.com/gui/domain/healthyuniversities.ac.uk)
  - [www.healthyuniversities.ac.uk](https://www.virustotal.com/gui/domain/www.healthyuniversities.ac.uk)
---
## Target (DOMAIN): [lancashire.ac.uk](https://www.virustotal.com/gui/domain/lancashire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.lancashire.ac.uk/](https://www.virustotal.com/gui/url/4479ae8940ff7752ea453d8a9c12471810a0bfb811e19abb00258e3b26911b3b) *(Verdict: 0/92 malicious)*
  - [https://lancashire.ac.uk/](https://www.virustotal.com/gui/url/28fb46dfef7a938bff845fbcded3947a8ad1ba8601daa0c0ec626c4d10eda66a) *(Verdict: 0/92 malicious)*
  - [http://knowledge.lancashire.ac.uk/](https://www.virustotal.com/gui/url/34fe247a4980ba99627024b20a07889c35f2aa1d1ee4cf551d1b1a89cc6d231f) *(Verdict: 0/92 malicious)*
  - [http://lancashire.ac.uk/](https://www.virustotal.com/gui/url/9d483e09ce542351acb56851cad6b630f8ce1f32fe81f99a4a44222d15a8a994) *(Verdict: 0/92 malicious)*
  - [https://onlinestore.lancashire.ac.uk/](https://www.virustotal.com/gui/url/91f5df4f98f47d279d226c8072da8b43f243489fc06fcff091bb8d4adde45f51) *(Verdict: 0/92 malicious)*
  - [http://virtualexperience.lancashire.ac.uk/](https://www.virustotal.com/gui/url/fb23dd4a16d1a062d0d78e1ddfb5b3a966d0a487f443881edd904f75274a8931) *(Verdict: 0/92 malicious)*
  - [https://students.lancashire.ac.uk/](https://www.virustotal.com/gui/url/bae68cc98b439d0efe8f8a1040c71cc48fab16f6b372c2670e116139a3ff531b) *(Verdict: 0/92 malicious)*
  - [https://portal.lancashire.ac.uk/](https://www.virustotal.com/gui/url/6e09f7d9ca3de41ba7729b84b287e11a3279e0781ecab800ef1927fd8c08cecd) *(Verdict: 0/92 malicious)*
  - [http://data.lancashire.ac.uk/](https://www.virustotal.com/gui/url/8d0d9ce1c9f83f1ab74ebbf5e6204129ba451ad85783c6dba8e9ca8f21977b7e) *(Verdict: 0/92 malicious)*
  - [https://virtualexperience.lancashire.ac.uk/](https://www.virustotal.com/gui/url/d92bad99866460bf7a8f9c49aa0ea742af3d0bc5bf509cb8225ce8e96564bb9f) *(Verdict: 0/91 malicious)*
  - [https://knowledge.lancashire.ac.uk/](https://www.virustotal.com/gui/url/eef4b664b71f92eb7712eb72414326403a6e845493758e8ddcebd154fe06e9e5) *(Verdict: 0/92 malicious)*
  - [https://nebula.lancashire.ac.uk/](https://www.virustotal.com/gui/url/b31f24ce06524b6e2abc7c0f23332e68a5a8ab4a13d0f7d2862e1a5e2a5eaebf) *(Verdict: 0/93 malicious)*
  - [https://hpca.lancashire.ac.uk/](https://www.virustotal.com/gui/url/16a9212d345f59860b86bd8cad6239f2d5a19acce93b0287f42c1006caa0e76e) *(Verdict: 0/93 malicious)*
  - [http://jobs.lancashire.ac.uk/](https://www.virustotal.com/gui/url/ebecfde24cf0018d510f7facd7577264667f6e100dee2d046a8ae2cbcea9fb18) *(Verdict: 0/91 malicious)*
  - [http://www.lancashire.ac.uk/](https://www.virustotal.com/gui/url/4d23905a73fd3c0fe29f643eaa9e8eeb653bcf23516ff93a96f6b24debfbd0a1) *(Verdict: 0/91 malicious)*
- **Communicating Malicious Files**:
  - [message (6).eml (d82e4622a773...)](https://www.virustotal.com/gui/file/d82e4622a773ea26ec93b2e555f30834504c650843327175b9147eacfe35282e) *(Verdict: 0/77 malicious)*
- **IP / Domain Resolutions**:
  - [64.239.109.1](https://www.virustotal.com/gui/ip-address/64.239.109.1) *(Date: 2026-01-21)*
  - [185.18.139.40](https://www.virustotal.com/gui/ip-address/185.18.139.40) *(Date: 2025-03-25)*
  - [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21) *(Date: 2024-12-19)*
- **Subdomains**:
  - [sfcrm.lancashire.ac.uk](https://www.virustotal.com/gui/domain/sfcrm.lancashire.ac.uk)
  - [stream.lancashire.ac.uk](https://www.virustotal.com/gui/domain/stream.lancashire.ac.uk)
  - [upload.lancashire.ac.uk](https://www.virustotal.com/gui/domain/upload.lancashire.ac.uk)
  - [vls.lancashire.ac.uk](https://www.virustotal.com/gui/domain/vls.lancashire.ac.uk)
  - [archive.lancashire.ac.uk](https://www.virustotal.com/gui/domain/archive.lancashire.ac.uk)
  - [crm.lancashire.ac.uk](https://www.virustotal.com/gui/domain/crm.lancashire.ac.uk)
  - [achievementandcareersplatform.lancashire.ac.uk](https://www.virustotal.com/gui/domain/achievementandcareersplatform.lancashire.ac.uk)
  - [stream-test.lancashire.ac.uk](https://www.virustotal.com/gui/domain/stream-test.lancashire.ac.uk)
  - [students.lancashire.ac.uk](https://www.virustotal.com/gui/domain/students.lancashire.ac.uk)
  - [student.lancashire.ac.uk](https://www.virustotal.com/gui/domain/student.lancashire.ac.uk)
  - [lacweb.lancashire.ac.uk](https://www.virustotal.com/gui/domain/lacweb.lancashire.ac.uk)
  - [resourcebooker-test.lancashire.ac.uk](https://www.virustotal.com/gui/domain/resourcebooker-test.lancashire.ac.uk)
  - [resourcebooker.lancashire.ac.uk](https://www.virustotal.com/gui/domain/resourcebooker.lancashire.ac.uk)
  - [wallet.lancashire.ac.uk](https://www.virustotal.com/gui/domain/wallet.lancashire.ac.uk)
  - [alumniportal-verify.lancashire.ac.uk](https://www.virustotal.com/gui/domain/alumniportal-verify.lancashire.ac.uk)
---
## Target (DOMAIN): [lancs-cumbrianti.ac.uk](https://www.virustotal.com/gui/domain/lancs-cumbrianti.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [lcaeducation.ac.uk](https://www.virustotal.com/gui/domain/lcaeducation.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.lcaeducation.ac.uk/](https://www.virustotal.com/gui/url/8116ae2cdb91c63fc6f28c02a2cbe0fc53988113ec500814c6d3f3a1ae54f7b7) *(Verdict: 0/98 malicious)*
  - [https://lcaeducation.ac.uk/](https://www.virustotal.com/gui/url/43b220e18de3d0cd935e6a71b4d21e6579075592c5dc9334d1efc8e5b6cfa68d) *(Verdict: 0/96 malicious)*
  - [http://lcaeducation.ac.uk/](https://www.virustotal.com/gui/url/ce58ed3999dbea18f95050896b045a804402ed785b0475dbb22a04f47ebc977e) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [52.142.146.75](https://www.virustotal.com/gui/ip-address/52.142.146.75) *(Date: 2025-07-26)*
  - [51.137.130.178](https://www.virustotal.com/gui/ip-address/51.137.130.178) *(Date: 2024-12-06)*
- **Subdomains**:
  - [uobm.lcaeducation.ac.uk](https://www.virustotal.com/gui/domain/uobm.lcaeducation.ac.uk)
  - [www.lcaeducation.ac.uk](https://www.virustotal.com/gui/domain/www.lcaeducation.ac.uk)
---
## Target (DOMAIN): [uclan.ac.uk](https://www.virustotal.com/gui/domain/uclan.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://uclan.ac.uk/](https://www.virustotal.com/gui/url/a53cc106367bb155ac181a8083652626195e83cd72ec6e2db7e09889529e5ced) *(Verdict: 0/92 malicious)*
  - [http://www5.uclan.ac.uk/](https://www.virustotal.com/gui/url/92063f03fd516fdb442f1b2f4ec2a4cbe4b156ff150a69532f45a95e54f50456) *(Verdict: 0/92 malicious)*
  - [http://uclan.ac.uk/](https://www.virustotal.com/gui/url/8af776246c5afb63083eb50840194907b021781e19cf40aeba18f57052438dc1) *(Verdict: 0/92 malicious)*
  - [https://london.uclan.ac.uk/](https://www.virustotal.com/gui/url/58bb1b37062472bdd558fb781f5f7f6744255a038a89713e25267bc5deaf24c7) *(Verdict: 0/92 malicious)*
  - [http://apps.uclan.ac.uk/](https://www.virustotal.com/gui/url/d3b6343758c7dc05ae21fcd95c94be58647fd7aee455ad26490b8837d018f1ef) *(Verdict: 0/92 malicious)*
  - [https://fs.uclan.ac.uk/](https://www.virustotal.com/gui/url/c5e0a226349b30a96c2f9f320df8e3cde98a64b5f9aed418e9de4de9fc69f2e1) *(Verdict: 0/92 malicious)*
  - [https://virtualservices.uclan.ac.uk/](https://www.virustotal.com/gui/url/206cc4fdd1834628330e40ae47cab28cdf12f50d6a25f3c2cf987a9e312ac5e2) *(Verdict: 0/92 malicious)*
  - [https://achiever.uclan.ac.uk/](https://www.virustotal.com/gui/url/7de90da04b19a64750a45c129916a88454562d46f930c5e37f01295dee7b208a) *(Verdict: 0/92 malicious)*
  - [https://star.uclan.ac.uk/](https://www.virustotal.com/gui/url/29e170059f79a04068fd0e33899af77c5176e5f89ecaa4c2f6e59df9d3c8ec63) *(Verdict: 0/92 malicious)*
  - [http://onlinestudy.uclan.ac.uk/](https://www.virustotal.com/gui/url/f811648744285908bc965125331ac3158988c2171fe204dfd4aa886e06abb008) *(Verdict: 0/92 malicious)*
  - [https://my.uclan.ac.uk/](https://www.virustotal.com/gui/url/971cde6c5c43793c6b447f1429365e042c9deb04038ca73d4f0de124d29b924f) *(Verdict: 0/92 malicious)*
  - [http://virtualexperience.uclan.ac.uk/](https://www.virustotal.com/gui/url/1f37bdde91fd1fd0c6967dff4785b071b42ddd313bb1bb4c1fa469fc7daa86d0) *(Verdict: 0/91 malicious)*
  - [http://student.uclan.ac.uk/](https://www.virustotal.com/gui/url/138914869da9ad6feca15bb6ec1ea04fdb4f46b8fb5a920fc2ae5e175deb9640) *(Verdict: 0/92 malicious)*
  - [http://websurveys.uclan.ac.uk/](https://www.virustotal.com/gui/url/9f0e344121167b661197b0af182599944f745b019662714d46c485f4d7b6707b) *(Verdict: 0/92 malicious)*
  - [https://student.uclan.ac.uk/](https://www.virustotal.com/gui/url/139c9d342a5b3556fdbadbf7a8b86b194c2430df0c2a876dd9aa563b07afadaf) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [C:\Windows\java.exe (00b5e99a6cd2...)](https://www.virustotal.com/gui/file/00b5e99a6cd231c738c041707027f5ee3fe820929dbbfb392c1c9ec251a4e699) *(Verdict: 62/76 malicious)*
  - [C:\Users\user\AppData\Local\Temp\cypu1w3f.ph4\letter.scr (01e1d0464ef1...)](https://www.virustotal.com/gui/file/01e1d0464ef1a2eb8ec570503a5b659aebbda1cbd860ab67f4019bc3e832624a) *(Verdict: 62/76 malicious)*
  - [c8e7891d2b099a440796fb2ed38bbee1.virus (02bb38fbb085...)](https://www.virustotal.com/gui/file/02bb38fbb08532619a40760994e6706596fa2ed7dbb9540d8236065b7103313f) *(Verdict: 57/76 malicious)*
  - [02fddd1104f7 (02fddd1104f7...)](https://www.virustotal.com/gui/file/02fddd1104f713a8ff3f9b57b0dc56f8020257c9d989b9835941ae4e169f9c55) *(Verdict: 63/76 malicious)*
  - [C:\Windows\java.exe (046ba9ced763...)](https://www.virustotal.com/gui/file/046ba9ced7634a9560d94a4ec4fcf97b3016f9596e3cfb0d0d58e3206bebb1de) *(Verdict: 58/74 malicious)*
  - [2dd036d6750fa66cce144721cbc4cd56.virus (04970cc7321d...)](https://www.virustotal.com/gui/file/04970cc7321db627ea85720a7228b8b1e20675fecab112d711980793cb5658b5) *(Verdict: 54/75 malicious)*
  - [urpq.scr (04a04d15dc61...)](https://www.virustotal.com/gui/file/04a04d15dc618b331bd1ece8d26eb75018ab435c3487c76d037813af1000bb0c) *(Verdict: 61/76 malicious)*
  - [C:\Users\user\AppData\Local\Temp\wckrypkw.nje\AAVHHY.PIF (04f26f14a8be...)](https://www.virustotal.com/gui/file/04f26f14a8befb572ed0eb1fc79f1d093e6f45dce4a5bd37f23cd16924840041) *(Verdict: 62/76 malicious)*
  - [C:\Windows\java.exe (06f75f5b9b3d...)](https://www.virustotal.com/gui/file/06f75f5b9b3d5d40738aa723d82dd907d1e8f93172ceb08798e0fe2e4133692c) *(Verdict: 62/77 malicious)*
  - [C:\Users\user\AppData\Local\Temp\tmp8A1D.tmp (08f480daa971...)](https://www.virustotal.com/gui/file/08f480daa971c2b226d4af12346e4ab0684eb402f5d426adb7a574956ff467af) *(Verdict: 63/76 malicious)*
  - [0c0193d4ce96 (0c0193d4ce96...)](https://www.virustotal.com/gui/file/0c0193d4ce96e6fcc26a5db546d6b03947ac6e38521b81dab5d42bb543358089) *(Verdict: 61/76 malicious)*
  - [C:\Users\user\AppData\Local\Temp\tmpBD80.tmp (0c1f734e3eac...)](https://www.virustotal.com/gui/file/0c1f734e3eac78909ddeeecc88f241d55ef62e8133d04ace05b53be0d2faeb45) *(Verdict: 62/76 malicious)*
  - [message.bat (0c4cb0cecff3...)](https://www.virustotal.com/gui/file/0c4cb0cecff3879fdd014ec2bb5a8967c1f81f24936e6bd9a1544d2e0ba0e98e) *(Verdict: 63/76 malicious)*
  - [C:\Windows\java.exe (0e04e19fbd43...)](https://www.virustotal.com/gui/file/0e04e19fbd438583a974f6ceb0535e65b13b7455d52f356ab4914bc0b28b087a) *(Verdict: 59/76 malicious)*
  - [b85dd9e105413f19c49b1806b813351c.virus (0e5f8a13bade...)](https://www.virustotal.com/gui/file/0e5f8a13bade5355ead80cd07b0256467721cfd7e595540565676daf43adc904) *(Verdict: 62/75 malicious)*
- **IP / Domain Resolutions**:
  - [64.239.109.1](https://www.virustotal.com/gui/ip-address/64.239.109.1) *(Date: 2026-01-26)*
  - [185.18.139.40](https://www.virustotal.com/gui/ip-address/185.18.139.40) *(Date: 2020-12-11)*
  - [193.61.249.38](https://www.virustotal.com/gui/ip-address/193.61.249.38) *(Date: 2020-02-16)*
  - [193.61.255.213](https://www.virustotal.com/gui/ip-address/193.61.255.213) *(Date: 2019-12-10)*
- **Subdomains**:
  - [studenthub.uclan.ac.uk](https://www.virustotal.com/gui/domain/studenthub.uclan.ac.uk)
  - [alumniportal.uclan.ac.uk](https://www.virustotal.com/gui/domain/alumniportal.uclan.ac.uk)
  - [cadaevaluation.uclan.ac.uk](https://www.virustotal.com/gui/domain/cadaevaluation.uclan.ac.uk)
  - [tconnectacts.uclan.ac.uk](https://www.virustotal.com/gui/domain/tconnectacts.uclan.ac.uk)
  - [snowgateway.uclan.ac.uk](https://www.virustotal.com/gui/domain/snowgateway.uclan.ac.uk)
  - [autodiscover.uclan.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.uclan.ac.uk)
  - [cp-portal.uclan.ac.uk](https://www.virustotal.com/gui/domain/cp-portal.uclan.ac.uk)
  - [alumniportal-verify.uclan.ac.uk](https://www.virustotal.com/gui/domain/alumniportal-verify.uclan.ac.uk)
  - [vetdigiedu.uclan.ac.uk](https://www.virustotal.com/gui/domain/vetdigiedu.uclan.ac.uk)
  - [aolive.uclan.ac.uk](https://www.virustotal.com/gui/domain/aolive.uclan.ac.uk)
  - [aou3.uclan.ac.uk](https://www.virustotal.com/gui/domain/aou3.uclan.ac.uk)
  - [laovpnusr0f.uclan.ac.uk](https://www.virustotal.com/gui/domain/laovpnusr0f.uclan.ac.uk)
  - [laovpnusr0e.uclan.ac.uk](https://www.virustotal.com/gui/domain/laovpnusr0e.uclan.ac.uk)
  - [laovpnusr0a.uclan.ac.uk](https://www.virustotal.com/gui/domain/laovpnusr0a.uclan.ac.uk)
  - [laovpnusr0d.uclan.ac.uk](https://www.virustotal.com/gui/domain/laovpnusr0d.uclan.ac.uk)
---
## Target (DOMAIN): [uclanresearch.ac.uk](https://www.virustotal.com/gui/domain/uclanresearch.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [unioflancashire.ac.uk](https://www.virustotal.com/gui/domain/unioflancashire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://unioflancashire.ac.uk/](https://www.virustotal.com/gui/url/5215e66ace9327486b2db53ed2620d5d1488da3c6682c06d56fc6949512853e6) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21) *(Date: 2025-01-20)*
- **Subdomains**:
  - [www.unioflancashire.ac.uk](https://www.virustotal.com/gui/domain/www.unioflancashire.ac.uk)
---
## Target (DOMAIN): [workingtogethernorthwest.ac.uk](https://www.virustotal.com/gui/domain/workingtogethernorthwest.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---